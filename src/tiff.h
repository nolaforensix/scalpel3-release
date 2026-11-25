// SPDX-License-Identifier: GPL-3.0-only
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors. See LICENSE.md and README.md for licensing information.

#ifndef SCALPEL_TIFF_H
#define SCALPEL_TIFF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Resource limits, not claims about the limits of the TIFF format.
#define TIFF_PARSE_MAX_IFDS 128U
#define TIFF_PARSE_MAX_EDGES 1024U
#define TIFF_PARSE_MAX_RANGES 4096U
#define TIFF_PARSE_MAX_ENTRIES 65536U
#define TIFF_PARSE_MAX_SAMPLES 64U

// Work units: one callback plus both physical eligibility walks per block.
// This is an aggregate operation cap, not a codec wall-clock deadline.
#define TIFF_READ_MAX_WORK UINT64_C(1048576)
#define TIFF_PARSE_WORK_BLOCKSIZE 512U

typedef enum TiffParseResult {
  TIFF_PARSE_INVALID,
  TIFF_PARSE_PARTIAL,
  TIFF_PARSE_DAMAGED,
  TIFF_PARSE_UNSUPPORTED,
  TIFF_PARSE_LIMIT,
  TIFF_PARSE_COMPLETE,
  TIFF_PARSE_METADATA                 // Non-validating: payload availability deferred.
} TiffParseResult;

typedef struct TiffField {
  uint64_t offset;
  uint64_t count;
  uint16_t type;
  bool present;
} TiffField;

typedef struct TiffImageInfo {
  uint64_t ifd_offset;
  uint64_t width;
  uint64_t height;
  uint64_t segment_count;
  uint64_t rows;
  uint64_t tile_width;
  TiffField segment_offsets;
  TiffField segment_counts;
  uint16_t compression;
  uint16_t photometric;
  uint16_t samples;
  uint16_t planar;
  uint16_t predictor;
  uint16_t fill_order;
  uint8_t bits[TIFF_PARSE_MAX_SAMPLES];
  uint8_t sample_format[TIFF_PARSE_MAX_SAMPLES];
  bool tiled;
} TiffImageInfo;

typedef struct TiffInfo {
  uint64_t referenced_extent;
  uint64_t required_extent;
  uint64_t failure_offset;
  uint64_t first_ifd_offset;
  uint64_t metadata_end;
  uint64_t payload_end;
  uint64_t width;
  uint64_t height;
  uint32_t image_ifds;
  uint32_t metadata_ifds;
  uint32_t payload_regions;
  uint32_t decoded_ifds;
  uint64_t decoded_bytes;
  uint16_t first_compression;
  bool header_valid;
  bool bigtiff;
  bool little_endian;
  bool structural_complete;
  bool read_limited;
  bool payload_decoded;              // Set only by successful tiff_validate.
  bool has_compressed_payload;
  bool has_uncompressed_payload;
  bool has_private_fields;
  bool extent_is_minimum;            // TIFF has no authoritative EOF field.
  TiffImageInfo images[TIFF_PARSE_MAX_IFDS];
} TiffInfo;

// Internal logical byte source, not a SearchSpec/backend callback. A NULL
// destination requests an availability check without copying bytes.
typedef bool (*TiffReadProc)(void *context, uint64_t offset, uint64_t size,
                             void *destination);

typedef struct TiffReadWork {
  uint64_t remaining;
  bool limited;
} TiffReadWork;

typedef struct TiffBudgetReader {
  TiffReadProc read;
  void *context;
  TiffReadWork work;
} TiffBudgetReader;

typedef struct TiffBuffer {
  const uint8_t *data;
  uint64_t length;
} TiffBuffer;

typedef struct TiffRange {
  uint64_t start;
  uint64_t end;
  bool payload;
} TiffRange;

typedef struct TiffNode {
  uint64_t offset;
  bool image;
} TiffNode;

typedef struct TiffEdge {
  uint16_t from;
  uint16_t to;
} TiffEdge;

typedef struct TiffParser {
  TiffReadProc read;
  void *read_context;
  bool read_failed;
  bool metadata_only;
  uint64_t length;
  uint64_t maximum;
  TiffInfo *info;
  TiffNode nodes[TIFF_PARSE_MAX_IFDS];
  TiffEdge edges[TIFF_PARSE_MAX_EDGES];
  TiffRange ranges[TIFF_PARSE_MAX_RANGES];
  uint32_t node_count;
  uint32_t edge_count;
  uint32_t range_count;
  uint32_t entry_count;
  uint8_t offset_size;
  uint8_t count_size;
  uint8_t entry_size;
  uint8_t alignment;
  uint8_t header_size;
} TiffParser;

typedef struct TiffImageFields {
  TiffField width, height, bits, compression, photometric, samples, rows;
  TiffField strip_offsets, strip_counts, tile_width, tile_height;
  TiffField tile_offsets, tile_counts, planar, predictor, sample_format;
  TiffField color_map, extra_samples, fill_order;
  TiffField jpeg_offset, jpeg_length, free_offsets, free_counts;
} TiffImageFields;

static inline uint64_t tiff_uint(const uint8_t *data, uint8_t size, bool little);
static inline uint8_t tiff_type_size(uint16_t type, bool bigtiff);
static inline bool tiff_buffer_read(void *context, uint64_t offset, uint64_t size,
                                    void *destination);
static inline uint64_t tiff_read_uint(TiffParser *parser, uint64_t offset,
                                      uint8_t size);
static inline TiffParseResult tiff_range(TiffParser *parser, uint64_t offset,
                                        uint64_t size, bool payload);
static inline TiffParseResult tiff_link(TiffParser *parser, uint32_t from,
                                       uint64_t offset, bool image);
static inline bool tiff_unsigned_field(const TiffField *field);
static inline uint64_t tiff_value(TiffParser *parser,
                                  const TiffField *field, uint64_t index);
static inline bool tiff_scalar(TiffParser *parser, const TiffField *field,
                               uint64_t fallback, uint64_t *value);
static inline bool tiff_compression_known(uint64_t compression);
static inline TiffParseResult tiff_payload_pairs(TiffParser *parser,
                                                const TiffField *offsets,
                                                const TiffField *counts);
static inline TiffParseResult tiff_image(TiffParser *parser,
                                        const TiffImageFields *fields,
                                        uint64_t ifd_offset);
static inline TiffParseResult tiff_directory(TiffParser *parser, uint32_t node);
static inline int tiff_range_compare(const void *left, const void *right);
static inline TiffParseResult tiff_graph_check(TiffParser *parser);
static inline TiffParseResult tiff_parse(const uint8_t *data, uint64_t length,
                                        uint64_t maximum_size, TiffInfo *info);
static inline TiffParseResult tiff_parse_reader(TiffReadProc read, void *context,
                                               uint64_t length, uint64_t maximum_size,
                                               TiffInfo *info);
static inline bool tiff_read_charge(TiffReadWork *work, uint64_t offset,
                                     uint64_t size, uint64_t blocksize);
static inline bool tiff_budget_read(void *context, uint64_t offset, uint64_t size,
                                    void *destination);
static inline TiffParseResult tiff_parse_source(TiffReadProc read, void *context,
                                               uint64_t length, uint64_t maximum_size,
                                               TiffInfo *info);
static inline TiffParseResult tiff_parse_core(TiffReadProc read, void *context,
    uint64_t length, uint64_t maximum_size, TiffInfo *info,
    bool metadata_only, TiffParser *capture);

// Charge before dispatch, including availability-only reads and failed reads.
// Division/subtraction avoid wraparound even for hostile 64-bit requests.
static inline bool tiff_read_charge(TiffReadWork *work, uint64_t offset,
                                     uint64_t size, uint64_t blocksize) {
  if (work->limited) {
    return false;
  }
  if (!blocksize || size > UINT64_MAX - offset || !work->remaining) {
    work->limited = true;
    return false;
  }
  const uint64_t blocks = size ? (offset + size - 1) / blocksize - offset / blocksize + 1 : 0;
  if (blocks > (work->remaining - 1) / 2) {
    work->limited = true;
    return false;
  }
  work->remaining -= 1 + 2 * blocks;
  return true;
}

static inline bool tiff_budget_read(void *context, uint64_t offset, uint64_t size,
                                    void *destination) {
  TiffBudgetReader *reader = (TiffBudgetReader *)context;
  return tiff_read_charge(&reader->work, offset, size, TIFF_PARSE_WORK_BLOCKSIZE)
      && reader->read(reader->context, offset, size, destination);
}

static inline uint64_t tiff_uint(const uint8_t *data, uint8_t size, bool little) {
  uint64_t value = 0;
  for (uint8_t i = 0; i < size; i++) {
    value = (value << 8) | data[little ? size - 1 - i : i];
  }
  return value;
}

static inline uint8_t tiff_type_size(uint16_t type, bool bigtiff) {
  static const uint8_t sizes[] = {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 0, 0, 8, 8, 8};
  if (type >= sizeof(sizes) || (!bigtiff && type >= 16)) {
    return 0;
  }
  return sizes[type];
}

static inline bool tiff_buffer_read(void *context, uint64_t offset, uint64_t size,
                                    void *destination) {
  const TiffBuffer *buffer = (const TiffBuffer *)context;
  if (offset > buffer->length || size > buffer->length - offset) {
    return false;
  }
  if (destination && size) {
    memcpy(destination, buffer->data + offset, (size_t)size);
  }
  return true;
}

static inline uint64_t tiff_read_uint(TiffParser *parser, uint64_t offset,
                                      uint8_t size) {
  uint8_t bytes[8];
  if (size > sizeof(bytes) || offset > parser->length || size > parser->length - offset
      || !parser->read(parser->read_context, offset, size, bytes)) {
    parser->read_failed = true;
    parser->info->failure_offset = offset;
    return 0;
  }
  return tiff_uint(bytes, size, parser->info->little_endian);
}

// Record the required end even if its bytes have not arrived. Only callers
// receiving COMPLETE may dereference it. No rounded-up disk extent is used.
static inline TiffParseResult tiff_range(TiffParser *parser, uint64_t offset,
                                        uint64_t size, bool payload) {
  if (size > UINT64_MAX - offset) {
    return TIFF_PARSE_DAMAGED;
  }
  const uint64_t end = offset + size;
  if (end > parser->info->required_extent) {
    parser->info->required_extent = end;
  }
  if (end > parser->maximum) {
    return TIFF_PARSE_LIMIT;
  }
  if (size && parser->range_count == TIFF_PARSE_MAX_RANGES) {
    return TIFF_PARSE_LIMIT;
  }
  if (!(payload && parser->metadata_only)
      && (end > parser->length || !parser->read(parser->read_context, offset, size, NULL))) {
    parser->info->failure_offset = offset;
    return TIFF_PARSE_PARTIAL;
  }
  if (size) {
    parser->ranges[parser->range_count++] = (TiffRange){offset, end, payload};
  }
  if (end > parser->info->referenced_extent) {
    parser->info->referenced_extent = end;
  }
  uint64_t *extent = payload ? &parser->info->payload_end : &parser->info->metadata_end;
  if (end > *extent) {
    *extent = end;
  }
  return TIFF_PARSE_COMPLETE;
}

static inline TiffParseResult tiff_link(TiffParser *parser, uint32_t from,
                                       uint64_t offset, bool image) {
  if (!offset) {
    return TIFF_PARSE_COMPLETE;
  }
  if (offset < parser->header_size || offset % parser->alignment) {
    return TIFF_PARSE_DAMAGED;
  }
  if (offset > parser->maximum || parser->count_size > parser->maximum - offset) {
    return TIFF_PARSE_LIMIT;
  }
  uint32_t to = 0;
  while (to < parser->node_count && parser->nodes[to].offset != offset) {
    to++;
  }
  if (to == parser->node_count) {
    if (to == TIFF_PARSE_MAX_IFDS) {
      return TIFF_PARSE_LIMIT;
    }
    parser->nodes[to] = (TiffNode){offset, image};
    parser->node_count++;
  }
  else if (parser->nodes[to].image != image) {
    return TIFF_PARSE_DAMAGED;
  }
  if (from != UINT32_MAX) {
    if (parser->edge_count == TIFF_PARSE_MAX_EDGES) {
      return TIFF_PARSE_LIMIT;
    }
    parser->edges[parser->edge_count++] = (TiffEdge){(uint16_t)from, (uint16_t)to};
  }
  return TIFF_PARSE_COMPLETE;
}

static inline bool tiff_unsigned_field(const TiffField *field) {
  return field->present && (field->type == 3 || field->type == 4
                            || field->type == 16);
}

static inline uint64_t tiff_value(TiffParser *parser,
                                  const TiffField *field, uint64_t index) {
  const uint8_t size = tiff_type_size(field->type, parser->info->bigtiff);
  return tiff_read_uint(parser, field->offset + index * size, size);
}

static inline bool tiff_scalar(TiffParser *parser, const TiffField *field,
                               uint64_t fallback, uint64_t *value) {
  *value = fallback;
  if (!field->present) {
    return true;
  }
  if (!tiff_unsigned_field(field) || field->count != 1) {
    return false;
  }
  *value = tiff_value(parser, field, 0);
  return true;
}

static inline bool tiff_compression_known(uint64_t compression) {
  switch (compression) {
  case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8:
  case 32773: case 32946: case 34676: case 34677: case 34712:
  case 34887: case 34925: case 50000: case 50001: case 50002: case 52546:
    return true;
  default:
    return false;
  }
}

static inline TiffParseResult tiff_payload_pairs(TiffParser *parser,
                                                const TiffField *offsets,
                                                const TiffField *counts) {
  if (!tiff_unsigned_field(offsets) || !tiff_unsigned_field(counts)
      || !offsets->count || offsets->count != counts->count) {
    return TIFF_PARSE_DAMAGED;
  }
  if (offsets->count > TIFF_PARSE_MAX_RANGES - parser->range_count) {
    return TIFF_PARSE_LIMIT;
  }
  for (uint64_t i = 0; i < offsets->count; i++) {
    const uint64_t offset = tiff_value(parser, offsets, i);
    const uint64_t size = tiff_value(parser, counts, i);
    if (offset < parser->header_size || size == 0) {
      return TIFF_PARSE_DAMAGED;
    }
    TiffParseResult result = tiff_range(parser, offset, size, true);
    if (result != TIFF_PARSE_COMPLETE) {
      return result;
    }
    parser->info->payload_regions++;
  }
  return TIFF_PARSE_COMPLETE;
}

static inline TiffParseResult tiff_image(TiffParser *parser,
                                        const TiffImageFields *f,
                                        uint64_t ifd_offset) {
  uint64_t width, height, compression, photo, samples, planar, predictor, fill;
  if (!tiff_scalar(parser, &f->width, 0, &width) || !width
      || !tiff_scalar(parser, &f->height, 0, &height) || !height
      || !tiff_scalar(parser, &f->compression, 1, &compression)
      || !tiff_scalar(parser, &f->photometric, UINT64_MAX, &photo)
      || !tiff_scalar(parser, &f->samples, 1, &samples) || !samples
      || !tiff_scalar(parser, &f->planar, 1, &planar) || (planar != 1 && planar != 2)
      || !tiff_scalar(parser, &f->predictor, 1, &predictor) || predictor < 1 || predictor > 3
      || !tiff_scalar(parser, &f->fill_order, 1, &fill) || (fill != 1 && fill != 2)) {
    return TIFF_PARSE_DAMAGED;
  }
  if (photo == UINT64_MAX) {
    return TIFF_PARSE_DAMAGED;
  }
  if (!tiff_compression_known(compression) || photo == 7 || (photo > 10 && photo != 32803
      && photo != 32844 && photo != 32845 && photo != 34892)) {
    return TIFF_PARSE_UNSUPPORTED;
  }
  if (samples > TIFF_PARSE_MAX_SAMPLES) {
    return TIFF_PARSE_LIMIT;
  }
  const TiffField *short_fields[] = {&f->compression, &f->photometric,
      &f->samples, &f->planar, &f->predictor, &f->fill_order};
  for (size_t i = 0; i < sizeof(short_fields) / sizeof(short_fields[0]); i++) {
    if (short_fields[i]->present && short_fields[i]->type != 3) {
      return TIFF_PARSE_DAMAGED;
    }
  }
  if ((f->bits.present && (f->bits.type != 3 || f->bits.count != samples))
      || (f->sample_format.present && (f->sample_format.type != 3 || f->sample_format.count != samples))) {
    return TIFF_PARSE_DAMAGED;
  }
  uint64_t bits[TIFF_PARSE_MAX_SAMPLES];
  uint64_t pixel_bits = 0;
  for (uint64_t i = 0; i < samples; i++) {
    bits[i] = f->bits.present ? tiff_value(parser, &f->bits, i) : 1;
    if (!bits[i] || bits[i] > 64) {
      return TIFF_PARSE_UNSUPPORTED;
    }
    pixel_bits += bits[i];
    const uint64_t format = f->sample_format.present
        ? tiff_value(parser, &f->sample_format, i) : 1;
    if (format < 1 || format > 6 || (predictor == 3 && format != 3)) {
      return TIFF_PARSE_DAMAGED;
    }
  }
  if ((photo == 2 || photo == 6 || photo == 8 || photo == 9 || photo == 10) && samples < 3) {
    return TIFF_PARSE_DAMAGED;
  }
  if (compression >= 2 && compression <= 4
      && (samples != 1 || bits[0] != 1 || photo > 1)) {
    return TIFF_PARSE_DAMAGED;
  }
  if (photo == 3 && (!f->color_map.present || f->color_map.type != 3
      || bits[0] > 16 || f->color_map.count != 3 * (UINT64_C(1) << bits[0]))) {
    return TIFF_PARSE_DAMAGED;
  }
  if (f->extra_samples.present) {
    if (f->extra_samples.type != 3 || f->extra_samples.count >= samples) {
      return TIFF_PARSE_DAMAGED;
    }
    for (uint64_t i = 0; i < f->extra_samples.count; i++) {
      if (tiff_value(parser, &f->extra_samples, i) > 2) {
        return TIFF_PARSE_DAMAGED;
      }
    }
  }
  const bool tiles = f->tile_offsets.present || f->tile_counts.present
      || f->tile_width.present || f->tile_height.present;
  if (tiles && (f->strip_offsets.present || f->strip_counts.present)) {
    return TIFF_PARSE_DAMAGED;
  }
  uint64_t across = 1, down, rows, tile_width = width;
  if (tiles) {
    if (!tiff_scalar(parser, &f->tile_width, 0, &tile_width) || !tile_width
        || !tiff_scalar(parser, &f->tile_height, 0, &rows) || !rows
        || tile_width % 16 || rows % 16) {
      return TIFF_PARSE_DAMAGED;
    }
    across = width / tile_width + (width % tile_width != 0);
  }
  else if (!tiff_scalar(parser, &f->rows, UINT32_MAX, &rows) || !rows) {
    return TIFF_PARSE_DAMAGED;
  }
  down = height / rows + (height % rows != 0);
  if (down > UINT64_MAX / across) {
    return TIFF_PARSE_DAMAGED;
  }
  const uint64_t per_plane = across * down;
  const uint64_t planes = planar == 2 ? samples : 1;
  if (per_plane > UINT64_MAX / planes) {
    return TIFF_PARSE_DAMAGED;
  }
  const TiffField *offsets = tiles ? &f->tile_offsets : &f->strip_offsets;
  const TiffField *counts = tiles ? &f->tile_counts : &f->strip_counts;
  if (!offsets->present || offsets->count != per_plane * planes) {
    return TIFF_PARSE_DAMAGED;
  }
  TiffParseResult result = tiff_payload_pairs(parser, offsets, counts);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  // Subsampled YCbCr and legacy JPEG need codec-specific storage rules.
  if (compression == 6 || (compression == 1 && photo == 6)) {
    return TIFF_PARSE_UNSUPPORTED;
  }
  if (compression == 1) {
    if (predictor != 1) {
      return TIFF_PARSE_DAMAGED;
    }
    for (uint64_t i = 0; i < counts->count; i++) {
      const uint64_t row_bits = planar == 2 ? bits[i / per_plane] : pixel_bits;
      if (tile_width > UINT64_MAX / row_bits) {
        return TIFF_PARSE_DAMAGED;
      }
      const uint64_t total_bits = tile_width * row_bits;
      const uint64_t stride = total_bits / 8 + (total_bits % 8 != 0);
      uint64_t stored_rows = rows;
      if (!tiles) {
        const uint64_t first_row = (i % per_plane) * rows;
        if (stored_rows > height - first_row) {
          stored_rows = height - first_row;
        }
      }
      if (stored_rows > UINT64_MAX / stride
          || tiff_value(parser, counts, i) != stride * stored_rows) {
        return TIFF_PARSE_DAMAGED;
      }
    }
    parser->info->has_uncompressed_payload = true;
  }
  else {
    parser->info->has_compressed_payload = true;
  }
  if (parser->info->image_ifds == 0) {
    parser->info->width = width;
    parser->info->height = height;
    parser->info->first_compression = (uint16_t)compression;
  }
  TiffImageInfo *image = &parser->info->images[parser->info->image_ifds++];
  *image = (TiffImageInfo){
      .ifd_offset = ifd_offset, .width = width, .height = height,
      .segment_count = counts->count, .compression = (uint16_t)compression,
      .rows = rows, .tile_width = tile_width, .segment_offsets = *offsets,
      .segment_counts = *counts, .photometric = (uint16_t)photo,
      .samples = (uint16_t)samples, .planar = (uint16_t)planar,
      .predictor = (uint16_t)predictor, .fill_order = (uint16_t)fill,
      .tiled = tiles};
  for (uint64_t i = 0; i < samples; i++) {
    image->bits[i] = (uint8_t)bits[i];
    image->sample_format[i] = f->sample_format.present
        ? (uint8_t)tiff_value(parser, &f->sample_format, i) : 1;
  }
  return TIFF_PARSE_COMPLETE;
}

static inline TiffParseResult tiff_directory(TiffParser *parser, uint32_t node) {
  const uint64_t offset = parser->nodes[node].offset;
  parser->info->failure_offset = offset;
  TiffParseResult result = tiff_range(parser, offset, parser->count_size, false);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  const uint64_t count = tiff_read_uint(parser, offset, parser->count_size);
  if (count == 0) {
    return TIFF_PARSE_DAMAGED;
  }
  if (count > TIFF_PARSE_MAX_ENTRIES - parser->entry_count) {
    return TIFF_PARSE_LIMIT;
  }
  parser->entry_count += (uint32_t)count;
  const uint64_t table_size = parser->count_size + count * parser->entry_size + parser->offset_size;
  result = tiff_range(parser, offset, table_size, false);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  TiffImageFields fields = {0};
  uint16_t last_tag = 0;
  for (uint64_t i = 0; i < count; i++) {
    const uint64_t pos = offset + parser->count_size + i * parser->entry_size;
    const uint16_t tag = (uint16_t)tiff_read_uint(parser, pos, 2);
    TiffField field = {0};
    field.present = true;
    field.type = (uint16_t)tiff_read_uint(parser, pos + 2, 2);
    field.count = tiff_read_uint(parser, pos + 4, parser->offset_size);
    const uint8_t type_size = tiff_type_size(field.type, parser->info->bigtiff);
    if ((i && tag <= last_tag)) {
      return TIFF_PARSE_DAMAGED;
    }
    last_tag = tag;
    if (!type_size) {
      return TIFF_PARSE_UNSUPPORTED;
    }
    if (field.count > UINT64_MAX / type_size) {
      return TIFF_PARSE_DAMAGED;
    }
    const uint64_t bytes = field.count * type_size;
    field.offset = pos + 4 + parser->offset_size;
    if (bytes > parser->offset_size) {
      field.offset = tiff_read_uint(parser, field.offset, parser->offset_size);
      if (field.offset < parser->header_size || field.offset % parser->alignment) {
        return TIFF_PARSE_DAMAGED;
      }
      result = tiff_range(parser, field.offset, bytes, false);
      if (result != TIFF_PARSE_COMPLETE) {
        return result;
      }
    }
    parser->info->has_private_fields |= tag >= 32768;
    TiffField *destination = NULL;
    switch (tag) {
    case 256: destination = &fields.width; break;
    case 257: destination = &fields.height; break;
    case 258: destination = &fields.bits; break;
    case 259: destination = &fields.compression; break;
    case 262: destination = &fields.photometric; break;
    case 266: destination = &fields.fill_order; break;
    case 273: destination = &fields.strip_offsets; break;
    case 277: destination = &fields.samples; break;
    case 278: destination = &fields.rows; break;
    case 279: destination = &fields.strip_counts; break;
    case 284: destination = &fields.planar; break;
    case 288: destination = &fields.free_offsets; break;
    case 289: destination = &fields.free_counts; break;
    case 317: destination = &fields.predictor; break;
    case 320: destination = &fields.color_map; break;
    case 322: destination = &fields.tile_width; break;
    case 323: destination = &fields.tile_height; break;
    case 324: destination = &fields.tile_offsets; break;
    case 325: destination = &fields.tile_counts; break;
    case 338: destination = &fields.extra_samples; break;
    case 339: destination = &fields.sample_format; break;
    case 513: destination = &fields.jpeg_offset; break;
    case 514: destination = &fields.jpeg_length; break;
    default: break;
    }
    if (destination) {
      *destination = field;
    }
    const bool known_pointer = tag == 330 || tag == 34665 || tag == 34853 || tag == 40965;
    if (known_pointer || field.type == 13 || field.type == 18) {
      if ((field.type != 4 && field.type != 13 && field.type != 16 && field.type != 18)
          || !field.count || (known_pointer && tag != 330 && field.count != 1)) {
        return TIFF_PARSE_DAMAGED;
      }
      if (field.count > TIFF_PARSE_MAX_EDGES - parser->edge_count) {
        return TIFF_PARSE_LIMIT;
      }
      for (uint64_t j = 0; j < field.count; j++) {
        const uint64_t child = tiff_value(parser, &field, j);
        if (!child) {
          return TIFF_PARSE_DAMAGED;
        }
        result = tiff_link(parser, node, child, tag == 330);
        if (result != TIFF_PARSE_COMPLETE) {
          return result;
        }
      }
    }
  }
  const uint64_t next = tiff_read_uint(parser, offset + table_size - parser->offset_size,
                                      parser->offset_size);
  result = tiff_link(parser, node, next, parser->nodes[node].image);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  if (!parser->nodes[node].image
      && (fields.width.present || fields.height.present || fields.bits.present
          || fields.compression.present || fields.photometric.present
          || fields.strip_offsets.present || fields.strip_counts.present
          || fields.tile_offsets.present || fields.tile_counts.present
          || fields.jpeg_offset.present || fields.jpeg_length.present)) {
    // An unexpected image-bearing metadata IFD must not become a hidden,
    // undecoded page. Its role needs explicit support before certification.
    return TIFF_PARSE_UNSUPPORTED;
  }
  if (fields.jpeg_offset.present || fields.jpeg_length.present) {
    if (fields.jpeg_offset.count != 1 || fields.jpeg_length.count != 1) {
      return TIFF_PARSE_DAMAGED;
    }
    result = tiff_payload_pairs(parser, &fields.jpeg_offset, &fields.jpeg_length);
    if (result != TIFF_PARSE_COMPLETE) {
      return result;
    }
  }
  if (fields.free_offsets.present || fields.free_counts.present) {
    // Free-list storage is not image content; do not claim a known file end
    // without implementing its allocation/overlap semantics.
    return TIFF_PARSE_UNSUPPORTED;
  }
  if (parser->nodes[node].image) {
    return tiff_image(parser, &fields, offset);
  }
  parser->info->metadata_ifds++;
  return TIFF_PARSE_COMPLETE;
}

static inline int tiff_range_compare(const void *left, const void *right) {
  const TiffRange *a = (const TiffRange *)left;
  const TiffRange *b = (const TiffRange *)right;
  if (a->start != b->start) {
    return a->start < b->start ? -1 : 1;
  }
  return a->end < b->end ? -1 : a->end != b->end;
}

static inline TiffParseResult tiff_graph_check(TiffParser *parser) {
  uint16_t indegree[TIFF_PARSE_MAX_IFDS] = {0};
  uint16_t ready[TIFF_PARSE_MAX_IFDS];
  uint32_t head = 0, tail = 0;
  for (uint32_t i = 0; i < parser->edge_count; i++) {
    indegree[parser->edges[i].to]++;
  }
  for (uint32_t i = 0; i < parser->node_count; i++) {
    if (!indegree[i]) {
      ready[tail++] = (uint16_t)i;
    }
  }
  while (head < tail) {
    const uint16_t node = ready[head++];
    for (uint32_t i = 0; i < parser->edge_count; i++) {
      if (parser->edges[i].from == node && --indegree[parser->edges[i].to] == 0) {
        ready[tail++] = parser->edges[i].to;
      }
    }
  }
  if (tail != parser->node_count) {
    return TIFF_PARSE_DAMAGED;
  }
  qsort(parser->ranges, parser->range_count, sizeof(parser->ranges[0]), tiff_range_compare);
  uint64_t metadata_end = 0, payload_end = 0;
  for (uint32_t i = 0; i < parser->range_count; i++) {
    const TiffRange *range = &parser->ranges[i];
    if ((range->payload && range->start < metadata_end)
        || (!range->payload && range->start < payload_end)) {
      return TIFF_PARSE_DAMAGED;
    }
    uint64_t *end = range->payload ? &payload_end : &metadata_end;
    if (range->end > *end) {
      *end = range->end;
    }
  }
  return TIFF_PARSE_COMPLETE;
}

// COMPLETE means all recognized structure and referenced ranges are present,
// not decoded validity, exact original EOF, or provenance. Opaque tag values
// may contain private pointers which this parser cannot interpret. Never use
// referenced_extent as a claim that arbitrary trailing bytes belong to TIFF.
// The input is borrowed/read-only. Work and scratch storage have fixed caps;
// LIMIT and UNSUPPORTED must not be promoted to successful file validation.
static inline TiffParseResult tiff_parse(const uint8_t *data, uint64_t length,
                                        uint64_t maximum_size, TiffInfo *info) {
  TiffBuffer buffer = {.data = data, .length = length};
  return tiff_parse_reader(data && length <= SIZE_MAX ? tiff_buffer_read : NULL,
      &buffer, length, maximum_size, info);
}

static inline TiffParseResult tiff_parse_reader(TiffReadProc read, void *context,
                                               uint64_t length, uint64_t maximum_size,
                                               TiffInfo *info) {
  TiffBudgetReader reader = {read, context, {TIFF_READ_MAX_WORK, false}};
  TiffParseResult result = tiff_parse_source(read ? tiff_budget_read : NULL, &reader,
                                             length, maximum_size, info);
  if (info && reader.work.limited) {
    info->read_limited = true;
  }
  return reader.work.limited ? TIFF_PARSE_LIMIT : result;
}

static inline TiffParseResult tiff_parse_source(TiffReadProc read, void *context,
                                               uint64_t length, uint64_t maximum_size,
                                               TiffInfo *info) {
  return tiff_parse_core(read, context, length, maximum_size, info, false, NULL);
}

// Metadata profiling reuses every directory, type, extent and graph check,
// but deliberately never returns COMPLETE or sets structural_complete.
static inline TiffParseResult tiff_parse_core(TiffReadProc read, void *context,
    uint64_t length, uint64_t maximum_size, TiffInfo *info,
    bool metadata_only, TiffParser *capture) {
  if (!info) {
    return TIFF_PARSE_INVALID;
  }
  memset(info, 0, sizeof(*info));
  info->extent_is_minimum = true;
  uint8_t header[16];
  if (!read || !maximum_size || length < 4 || !read(context, 0, 4, header)
      || !((header[0] == 'I' && header[1] == 'I') || (header[0] == 'M' && header[1] == 'M'))) {
    return TIFF_PARSE_INVALID;
  }
  info->little_endian = header[0] == 'I';
  const uint64_t magic = tiff_uint(header + 2, 2, info->little_endian);
  if (magic != 42 && magic != 43) {
    return TIFF_PARSE_INVALID;
  }
  info->bigtiff = magic == 43;
  TiffParser parser = {0};
  parser.metadata_only = metadata_only;
  parser.read = read;
  parser.read_context = context;
  parser.length = length < maximum_size ? length : maximum_size;
  parser.maximum = maximum_size;
  parser.info = info;
  parser.offset_size = info->bigtiff ? 8 : 4;
  parser.count_size = info->bigtiff ? 8 : 2;
  parser.entry_size = info->bigtiff ? 20 : 12;
  // Libtiff 4.7 writes word-aligned BigTIFF IFDs/value arrays, including
  // offsets not divisible by eight. Reads remain bytewise and fully bounded.
  parser.alignment = 2;
  parser.header_size = info->bigtiff ? 16 : 8;
  TiffParseResult result = tiff_range(&parser, 0, parser.header_size, false);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  if (!read(context, 0, parser.header_size, header)) {
    return TIFF_PARSE_PARTIAL;
  }
  if (info->bigtiff && (tiff_uint(header + 4, 2, info->little_endian) != 8
                        || tiff_uint(header + 6, 2, info->little_endian) != 0)) {
    return TIFF_PARSE_DAMAGED;
  }
  info->first_ifd_offset = tiff_uint(header + (info->bigtiff ? 8 : 4),
                                    parser.offset_size, info->little_endian);
  if (!info->first_ifd_offset) {
    return TIFF_PARSE_DAMAGED;
  }
  result = tiff_link(&parser, UINT32_MAX, info->first_ifd_offset, true);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  info->header_valid = true;
  for (uint32_t i = 0; i < parser.node_count; i++) {
    result = tiff_directory(&parser, i);
    if (parser.read_failed) {
      return TIFF_PARSE_PARTIAL;
    }
    if (result != TIFF_PARSE_COMPLETE) {
      return result;
    }
  }
  result = tiff_graph_check(&parser);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  info->structural_complete = !metadata_only;
  info->failure_offset = 0;
  if (capture) {
    *capture = parser;
    capture->info = NULL;
    capture->read = NULL;
    capture->read_context = NULL;
  }
  return metadata_only ? TIFF_PARSE_METADATA : TIFF_PARSE_COMPLETE;
}

#if defined(SCALPEL_H) || defined(SCALPEL_TIFF_DECODE)

#include <stdio.h>
#include <tiffio.h>
#include <tiffvers.h>
#include <zlib.h>

#ifndef TIFFLIB_AT_LEAST
#error "Scalpel TIFF decoding requires libtiff >= 4.6.1"
#elif !TIFFLIB_AT_LEAST(4, 6, 1)
#error "Scalpel TIFF decoding requires libtiff >= 4.6.1"
#endif

typedef struct TiffDecodeLimits {
  uint64_t decoded_bytes;
  uint64_t segment_bytes;
  uint64_t library_bytes;
  uint64_t pixels;
  uint64_t read_bytes;
  uint64_t operations;
} TiffDecodeLimits;

typedef struct TiffMemory {
  const uint8_t *data;
  TiffReadProc read;
  void *read_context;
  uint64_t length;
  uint64_t position;
  uint64_t read_bytes;
  uint64_t operations;
  TiffDecodeLimits limits;
  bool failed;
  bool limited;
} TiffMemory;

static inline TiffDecodeLimits tiff_decode_limits(void);
static inline bool tiff_memory_step(TiffMemory *memory);
static inline tmsize_t tiff_memory_read(thandle_t handle, void *buffer, tmsize_t size);
static inline tmsize_t tiff_memory_write(thandle_t handle, void *buffer, tmsize_t size);
static inline toff_t tiff_memory_seek(thandle_t handle, toff_t offset, int whence);
static inline int tiff_memory_close(thandle_t handle);
static inline toff_t tiff_memory_size(thandle_t handle);
static inline int tiff_memory_map(thandle_t handle, void **data, toff_t *size);
static inline void tiff_memory_unmap(thandle_t handle, void *data, toff_t size);
static inline int tiff_memory_diagnostic(TIFF *tif, void *user_data,
                                        const char *module, const char *format,
                                        va_list args);
static inline TiffParseResult tiff_decode(const uint8_t *data, TiffInfo *info,
                                         const TiffDecodeLimits *limits);
static inline TiffParseResult tiff_decode_reader(TiffReadProc read, void *context,
                                                TiffInfo *info,
                                                const TiffDecodeLimits *limits);
static inline TiffParseResult tiff_decode_selection(TiffReadProc read, void *context,
    TiffInfo *info, const TiffDecodeLimits *limits, uint32_t page, uint32_t segment);
static inline TiffParseResult tiff_validate(const uint8_t *data, uint64_t length,
                                           uint64_t maximum_size, TiffInfo *info,
                                           const TiffDecodeLimits *limits);

// Aggregate work and memory bounds, not a hard wall-clock timeout for codecs.
static inline TiffDecodeLimits tiff_decode_limits(void) {
  return (TiffDecodeLimits){
      .decoded_bytes = UINT64_C(256) * 1024 * 1024,
      .segment_bytes = UINT64_C(16) * 1024 * 1024,
      .library_bytes = UINT64_C(64) * 1024 * 1024,
      .pixels = UINT64_C(128) * 1024 * 1024,
      .read_bytes = UINT64_C(1024) * 1024 * 1024,
      .operations = 100000};
}

static inline bool tiff_memory_step(TiffMemory *memory) {
  if (memory->failed || memory->limited) {
    return false;
  }
  if (memory->operations >= memory->limits.operations) {
    memory->limited = true;
    return false;
  }
  memory->operations++;
  return true;
}

static inline tmsize_t tiff_memory_read(thandle_t handle, void *buffer, tmsize_t size) {
  TiffMemory *memory = (TiffMemory *)handle;
  if (!tiff_memory_step(memory)) {
    return 0;
  }
  if (size < 0 || memory->position > memory->length
      || (uint64_t)size > memory->length - memory->position) {
    memory->failed = true;
    return 0;
  }
  if ((uint64_t)size > memory->limits.read_bytes - memory->read_bytes) {
    memory->limited = true;
    return 0;
  }
  if (size) {
    if (memory->read) {
      if (!memory->read(memory->read_context, memory->position, (uint64_t)size, buffer)) {
        memory->failed = true;
        return 0;
      }
    }
    else {
      memcpy(buffer, memory->data + memory->position, (size_t)size);
    }
  }
  memory->position += (uint64_t)size;
  memory->read_bytes += (uint64_t)size;
  return size;
}

static inline tmsize_t tiff_memory_write(thandle_t handle, void *buffer, tmsize_t size) {
  (void)buffer;
  (void)size;
  ((TiffMemory *)handle)->failed = true;
  return 0;
}

static inline toff_t tiff_memory_seek(thandle_t handle, toff_t offset, int whence) {
  TiffMemory *memory = (TiffMemory *)handle;
  if (!tiff_memory_step(memory)) {
    return (toff_t)-1;
  }
  uint64_t position = 0;
  if (whence == SEEK_SET) {
    position = offset;
  }
  else if (whence == SEEK_CUR || whence == SEEK_END) {
    const uint64_t base = whence == SEEK_CUR ? memory->position : memory->length;
    // toff_t is unsigned; relative negative offsets use its two's-complement
    // representation. Do not rely on implementation-defined signed casts.
    if (offset & (UINT64_C(1) << 63)) {
      const uint64_t back = ~offset + UINT64_C(1);
      if (back > base) {
        memory->failed = true;
        return (toff_t)-1;
      }
      position = base - back;
    }
    else {
      if (offset > UINT64_MAX - base) {
        memory->failed = true;
        return (toff_t)-1;
      }
      position = base + offset;
    }
  }
  else {
    memory->failed = true;
    return (toff_t)-1;
  }
  if (position > memory->length) {
    memory->failed = true;
    return (toff_t)-1;
  }
  memory->position = position;
  return position;
}

static inline int tiff_memory_close(thandle_t handle) {
  (void)handle;
  return 0;
}

static inline toff_t tiff_memory_size(thandle_t handle) {
  TiffMemory *memory = (TiffMemory *)handle;
  return tiff_memory_step(memory) ? memory->length : 0;
}

static inline int tiff_memory_map(thandle_t handle, void **data, toff_t *size) {
  (void)handle;
  *data = NULL;
  *size = 0;
  return 0;
}

static inline void tiff_memory_unmap(thandle_t handle, void *data, toff_t size) {
  (void)handle;
  (void)data;
  (void)size;
}

static inline int tiff_memory_diagnostic(TIFF *tif, void *user_data,
                                        const char *module, const char *format,
                                        va_list args) {
  (void)tif;
  (void)module;
  (void)format;
  (void)args;
  // Even a successful decoder return cannot override a repair/truncation
  // warning. Unknown-tag warnings are conservatively not certified either.
  ((TiffMemory *)user_data)->failed = true;
  return 1;
}

// Internal: info must be the COMPLETE structural result for these same bytes.
static inline TiffParseResult tiff_decode(const uint8_t *data, TiffInfo *info,
                                         const TiffDecodeLimits *limits) {
  TiffBuffer buffer = {data, info->referenced_extent};
  return tiff_decode_reader(tiff_buffer_read, &buffer, info, limits);
}

// The decoder sees the same bounded logical bytes as the structural parser.
// Fragment trials do not allocate/copy an entire tentative file.
static inline TiffParseResult tiff_decode_reader(TiffReadProc read, void *context,
                                                TiffInfo *info,
                                                const TiffDecodeLimits *limits) {
  return tiff_decode_selection(read, context, info, limits, UINT32_MAX, UINT32_MAX);
}

// A single-segment probe is pruning evidence, never complete-file validation.
static inline TiffParseResult tiff_decode_selection(TiffReadProc read, void *context,
    TiffInfo *info, const TiffDecodeLimits *limits, uint32_t selected_page,
    uint32_t selected_segment) {
  const bool selected = selected_page != UINT32_MAX;
  info->payload_decoded = false;
  if (selected && (selected_page >= info->image_ifds
      || selected_segment >= info->images[selected_page].segment_count)) {
    return TIFF_PARSE_INVALID;
  }
  if (!limits->decoded_bytes || !limits->segment_bytes || !limits->library_bytes
      || !limits->pixels || !limits->read_bytes || !limits->operations
      || limits->segment_bytes > PTRDIFF_MAX || limits->library_bytes > PTRDIFF_MAX) {
    return TIFF_PARSE_LIMIT;
  }
  uint64_t pixels = 0;
  for (uint32_t i = 0; i < info->image_ifds; i++) {
    const TiffImageInfo *image = &info->images[i];
    if (image->width > UINT32_MAX || image->height > UINT32_MAX
        || !TIFFIsCODECConfigured(image->compression)) {
      return TIFF_PARSE_UNSUPPORTED;
    }
    if (image->height > (limits->pixels - pixels) / image->width) {
      return TIFF_PARSE_LIMIT;
    }
    pixels += image->width * image->height;
  }
  TiffMemory memory = {.read = read, .read_context = context,
                        .length = info->referenced_extent, .limits = *limits};
  TIFFOpenOptions *options = TIFFOpenOptionsAlloc();
  if (!options) {
    return TIFF_PARSE_LIMIT;
  }
  TIFFOpenOptionsSetMaxSingleMemAlloc(options, (tmsize_t)limits->segment_bytes);
  TIFFOpenOptionsSetMaxCumulatedMemAlloc(options, (tmsize_t)limits->library_bytes);
  TIFFOpenOptionsSetErrorHandlerExtR(options, tiff_memory_diagnostic, &memory);
  TIFFOpenOptionsSetWarningHandlerExtR(options, tiff_memory_diagnostic, &memory);
  // No writable mmap alias; no synthetic strip chopping; visit the checked
  // image IFD list explicitly rather than silently omitting SubIFDs.
  TIFF *tif = TIFFClientOpenExt("scalpel-memory-tiff", "rmch", (thandle_t)&memory,
      tiff_memory_read, tiff_memory_write, tiff_memory_seek, tiff_memory_close,
      tiff_memory_size, tiff_memory_map, tiff_memory_unmap, options);
  TIFFOpenOptionsFree(options);
  TiffParseResult result = TIFF_PARSE_DAMAGED;
  void *scratch = NULL;
  uint64_t capacity = 0;
  if (!tif) {
    return memory.limited ? TIFF_PARSE_LIMIT : TIFF_PARSE_DAMAGED;
  }
  for (uint32_t page = 0; page < info->image_ifds; page++) {
    if (selected && page != selected_page) {
      continue;
    }
    const TiffImageInfo *image = &info->images[page];
    if (!tiff_memory_step(&memory) || !TIFFSetSubDirectory(tif, image->ifd_offset)
        || memory.failed || memory.limited) {
      goto done;
    }
    uint32_t width = 0, height = 0, rows = 0;
    uint16_t compression = 0;
    const bool tiled = TIFFIsTiled(tif) != 0;
    if (!TIFFGetField(tif, TIFFTAG_IMAGEWIDTH, &width)
        || !TIFFGetField(tif, TIFFTAG_IMAGELENGTH, &height)
        || !TIFFGetFieldDefaulted(tif, TIFFTAG_COMPRESSION, &compression)
        || width != image->width || height != image->height
        || compression != image->compression || tiled != image->tiled) {
      goto done;
    }
    const uint32_t segments = tiled ? TIFFNumberOfTiles(tif) : TIFFNumberOfStrips(tif);
    if (segments != image->segment_count || !segments
        || (!tiled && (!TIFFGetFieldDefaulted(tif, TIFFTAG_ROWSPERSTRIP, &rows) || !rows))) {
      goto done;
    }
    for (uint32_t segment = 0; segment < segments; segment++) {
      if (selected && segment != selected_segment) {
        continue;
      }
      if (!tiff_memory_step(&memory)) {
        goto done;
      }
      uint64_t expected;
      if (tiled) {
        expected = TIFFTileSize64(tif);
      }
      else {
        const uint64_t per_plane = height / rows + (height % rows != 0);
        const uint64_t first_row = (segment % per_plane) * rows;
        const uint32_t actual_rows = height - first_row < rows
            ? (uint32_t)(height - first_row) : rows;
        expected = TIFFVStripSize64(tif, actual_rows);
      }
      if (!expected || memory.failed || memory.limited) {
        goto done;
      }
      if (expected > limits->segment_bytes
          || expected > limits->decoded_bytes - info->decoded_bytes) {
        result = TIFF_PARSE_LIMIT;
        goto done;
      }
      if (expected > capacity) {
        void *replacement = realloc(scratch, (size_t)expected);
        if (!replacement) {
          result = TIFF_PARSE_LIMIT;
          goto done;
        }
        scratch = replacement;
        capacity = expected;
      }
      const tmsize_t decoded = tiled
          ? TIFFReadEncodedTile(tif, segment, scratch, (tmsize_t)-1)
          : TIFFReadEncodedStrip(tif, segment, scratch, (tmsize_t)-1);
      if (decoded < 0 || (uint64_t)decoded != expected || memory.failed || memory.limited) {
        goto done;
      }
      info->decoded_bytes += expected;
    }
    info->decoded_ifds++;
  }
  result = TIFF_PARSE_COMPLETE;
done:
  TIFFClose(tif);
  free(scratch);
  if (memory.limited) {
    result = TIFF_PARSE_LIMIT;
  }
  else if (memory.failed) {
    result = TIFF_PARSE_DAMAGED;
  }
  info->payload_decoded = !selected && result == TIFF_PARSE_COMPLETE;
  return result;
}

static inline TiffParseResult tiff_validate(const uint8_t *data, uint64_t length,
                                           uint64_t maximum_size, TiffInfo *info,
                                           const TiffDecodeLimits *limits) {
  TiffParseResult result = tiff_parse(data, length, maximum_size, info);
  if (result != TIFF_PARSE_COMPLETE) {
    return result;
  }
  TiffDecodeLimits defaults = tiff_decode_limits();
  return tiff_decode(data, info, limits ? limits : &defaults);
}

// Require the zlib wrapper and its Adler checksum, not a decoder's optional
// raw-Deflate fallback. Bounded scratch is independent of compressed length.
static inline TiffParseResult tiff_deflate_integrity(TiffReadProc read, void *context,
    uint64_t offset, uint64_t size, uint64_t decoded_limit) {
  if (!read || !size || !decoded_limit || offset > UINT64_MAX - size) {
    return TIFF_PARSE_INVALID;
  }
  z_stream stream = {0};
  if (inflateInit(&stream) != Z_OK) {
    return TIFF_PARSE_LIMIT;
  }
  uint8_t input[4096], output[4096];
  uint64_t consumed = 0, produced = 0;
  TiffParseResult result = TIFF_PARSE_DAMAGED;
  for (;;) {
    if (!stream.avail_in && consumed < size) {
      const uint64_t take = size - consumed < sizeof(input) ? size - consumed : sizeof(input);
      if (!read(context, offset + consumed, take, input)) {
        break;
      }
      consumed += take;
      stream.next_in = input;
      stream.avail_in = (uInt)take;
    }
    stream.next_out = output;
    stream.avail_out = sizeof(output);
    const uInt before = stream.avail_in;
    const int status = inflate(&stream, Z_NO_FLUSH);
    const uint64_t amount = sizeof(output) - stream.avail_out;
    if (amount > decoded_limit - produced || status == Z_MEM_ERROR) {
      result = TIFF_PARSE_LIMIT;
      break;
    }
    produced += amount;
    if (status == Z_STREAM_END) {
      if (produced && consumed == size && !stream.avail_in) {
        result = TIFF_PARSE_COMPLETE;
      }
      break;
    }
    if (status != Z_OK || (before == stream.avail_in && !amount)) {
      break;
    }
  }
  inflateEnd(&stream);
  return result;
}

#endif

#if defined(SCALPEL_TIFF_RAW_PROTOTYPE) || defined(SCALPEL_H)
#include <openssl/evp.h>

// TIFF-local engine with a materialized owner and explicit physical mapping.
// The native bridge commits through an internal adoption callback; standalone
// controls use the same engine without requiring a new validator API.
#define TIFF_RAW_VERSION UINT64_C(0x54494646524d0005)
#define TIFF_RAW_MAX_BYTES UINT64_C(67108864)
#define TIFF_RAW_FIXED 128U
#define TIFF_RAW_CHOICES 8U
#define TIFF_RAW_LOOKAHEAD 32U
#define TIFF_RAW_VISIBLE 1U
#define TIFF_RAW_COVERED 2U
typedef enum TiffRawResult {
  TIFF_RAW_PAUSED, TIFF_RAW_PARTIAL, TIFF_RAW_AMBIGUOUS,
  TIFF_RAW_RETRY, TIFF_RAW_STALE, TIFF_RAW_COMPLETE_PROMISING
} TiffRawResult;
typedef enum TiffRawPhase { TIFF_RAW_ANCHOR, TIFF_RAW_SCAN, TIFF_RAW_EVALUATE,
                            TIFF_RAW_COMMIT, TIFF_RAW_FINISH } TiffRawPhase;
typedef struct TiffRawCandidate {
  uint64_t *map, length, count;
  uint8_t *data;
} TiffRawCandidate;
typedef struct TiffRawIO {
  TiffReadProc read;
  unsigned (*status)(void *, uint64_t);
  int (*stop)(void *);
  void *context;
  uint64_t image_size, maximum;
  uint32_t blocksize;
  uint8_t image_id[32];
  TiffRawCandidate *candidate;
  bool (*adopt)(void *, const TiffRawCandidate *);
} TiffRawIO;
typedef struct TiffRawFixed {
  uint64_t logical, actual;
  uint8_t digest[32];
} TiffRawFixed;
typedef struct TiffRawProfile {
  uint64_t extent, start, end, stride;
  uint16_t samples;
} TiffRawProfile;
typedef struct TiffRawChoice { uint64_t actual, cost; } TiffRawChoice;
typedef struct TiffRawState {
  uint64_t version, header, image_size, maximum, first_ifd, next_anchor;
  uint64_t prefix_length, next_actual, eval_blocks, eval_cost;
  uint64_t best_actual, best_blocks, best_cost;
  uint32_t blocksize, phase, fixed_count, choice_count, eval_index, ambiguous;
  uint8_t image_id[32], prefix_digest[32], map_digest[32], profile_digest[32];
  uint8_t metadata_digest[32];
  TiffRawProfile profile;
  TiffRawFixed fixed[TIFF_RAW_FIXED];
  TiffRawChoice choices[TIFF_RAW_CHOICES];
} TiffRawState;
typedef struct TiffRawContext {
  TiffRawIO *io;
  TiffRawState *state;
  // Transient preview only: the scoring overlay never acquires owner privileges.
  const TiffRawCandidate *coverage_owner;
  uint64_t remaining, anchor, ifd_block, trial_actual, trial_blocks;
  uint64_t *used_slots, used_count;
  bool batch_pairs;
  bool paused, retry;
} TiffRawContext;

static inline uint64_t tiff_raw_blocks(uint64_t bytes, uint32_t blocksize);
static inline bool tiff_raw_tick(TiffRawContext *c);
static inline bool tiff_raw_digest(const void *data, size_t size, uint8_t out[32]);
static inline bool tiff_raw_binding(TiffRawContext *c, const TiffRawCandidate *p,
                                    uint8_t bytes[32], uint8_t map[32]);
static inline bool tiff_raw_pair(TiffRawContext *c, uint64_t logical, uint64_t actual);
static inline bool tiff_raw_physical(TiffRawContext *c, uint64_t logical, uint64_t actual,
    uint64_t inside, uint64_t size, void *out);
static inline bool tiff_raw_metadata_actual(const TiffRawContext *c,
    uint64_t logical, uint64_t *actual);
static inline bool tiff_raw_metadata(void *context, uint64_t offset, uint64_t size, void *out);
static inline bool tiff_raw_fixed_check(TiffRawContext *c, bool initialize);
static inline bool tiff_raw_metadata_digest(TiffRawContext *c,
    const TiffParser *parser, uint8_t out[32]);
static inline bool tiff_raw_profile(TiffRawContext *c);
static inline bool tiff_raw_mapped(void *context, uint64_t offset, uint64_t size, void *out);
static inline uint64_t tiff_raw_score(TiffRawContext *c, uint64_t logical);
static inline void tiff_raw_scan_reset(TiffRawState *s);
static inline bool tiff_raw_sane(const TiffRawState *s, const TiffRawIO *io);
static inline bool tiff_raw_owner_check(TiffRawContext *c);
static inline TiffRawResult tiff_raw_adopt(TiffRawContext *c);
static inline TiffRawResult tiff_raw_search_indexed(TiffRawContext context);
static inline TiffRawResult tiff_raw_make_index(TiffRawContext *context);
static inline TiffRawResult tiff_raw_search(TiffRawIO *io, TiffRawState *s, uint64_t budget);

static inline uint64_t tiff_raw_blocks(uint64_t bytes, uint32_t blocksize) {
  return bytes ? (bytes - 1) / blocksize + 1 : 0;
}
static inline bool tiff_raw_tick(TiffRawContext *c) {
  if (!c->remaining || (c->io->stop && c->io->stop(c->io->context))) {
    c->paused = true;
    return false;
  }
  c->remaining--;
  return true;
}
static inline bool tiff_raw_digest(const void *data, size_t size, uint8_t out[32]) {
  unsigned int n = 0;
  return EVP_Digest(data, size, out, &n, EVP_sha256(), NULL) && n == 32;
}
static inline bool tiff_raw_binding(TiffRawContext *c, const TiffRawCandidate *p,
                                    uint8_t bytes[32], uint8_t map[32]) {
  if (!p || !p->data || !p->map || !p->length || p->length > TIFF_RAW_MAX_BYTES
      || p->count > TIFF_RAW_MAX_BYTES / 64) {
    return false;
  }
  EVP_MD_CTX *hash = EVP_MD_CTX_new();
  if (!hash) {
    c->retry = true;
    return false;
  }
  bool ok = EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1;
  for (uint64_t at = 0; ok && at < p->length;) {
    uint64_t take = p->length - at;
    if (take > 4096) {
      take = 4096;
    }
    ok = tiff_raw_tick(c) && EVP_DigestUpdate(hash, p->data + at, (size_t)take) == 1;
    at += take;
  }
  unsigned int n = 0;
  ok = ok && EVP_DigestFinal_ex(hash, bytes, &n) == 1 && n == 32
      && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1;
  for (uint64_t i = 0; ok && i < p->count; i++) {
    if (!(i % 64) && !tiff_raw_tick(c)) {
      ok = false;
      break;
    }
    uint8_t encoded[8];
    for (unsigned j = 0; j < 8; j++) {
      encoded[j] = (uint8_t)(p->map[i] >> (8 * j));
    }
    ok = EVP_DigestUpdate(hash, encoded, sizeof(encoded)) == 1;
  }
  ok = ok && EVP_DigestFinal_ex(hash, map, &n) == 1 && n == 32;
  EVP_MD_CTX_free(hash);
  if (!ok && !c->paused) {
    c->retry = true;
  }
  return ok;
}

// Coverage exemption is ONLY the same currently materialized logical pair.
static inline bool tiff_raw_pair(TiffRawContext *c, uint64_t logical, uint64_t actual) {
  TiffRawIO *io = c->io;
  const TiffRawCandidate *p = io->candidate;
  if ((!c->batch_pairs && !tiff_raw_tick(c))
      || actual >= tiff_raw_blocks(io->image_size, io->blocksize)) {
    return false;
  }
  unsigned status = io->status(io->context, actual);
  const TiffRawCandidate *owner = c->coverage_owner ? c->coverage_owner : p;
  if (!(status & TIFF_RAW_VISIBLE)
      || ((status & TIFF_RAW_COVERED) && (logical >= owner->count
          || logical >= tiff_raw_blocks(owner->length, io->blocksize) || owner->map[logical] != actual))) {
    return false;
  }
  for (uint32_t i = 0; i < c->state->fixed_count; i++) {
    const TiffRawFixed *f = &c->state->fixed[i];
    if ((logical == f->logical && actual != f->actual)
        || (logical != f->logical && actual == f->actual)) {
      return false;
    }
  }
  if (c->used_slots) {
    // At most21 comparisons under the admitted64MiB/min64-byte geometry.
    // Entries refer only to unchanged old-prefix slots after append adoption.
    uint64_t low = 0, high = c->used_count;
    while (low < high) {
      const uint64_t middle = low + (high - low) / 2;
      const uint64_t slot = c->used_slots[middle] - 1;
      const uint64_t value = p->map[slot];
      if (value == actual) {
        return slot == logical;
      }
      if (value < actual) {
        low = middle + 1;
      }
      else {
        high = middle;
      }
    }
  }
  else {
    for (uint64_t i = 0; i < p->count; i++) {
      if (!(i % 64) && !tiff_raw_tick(c)) {
        return false;
      }
      if (i != logical && p->map[i] == actual) {
        return false;
      }
    }
  }
  return true;
}
static inline bool tiff_raw_physical(TiffRawContext *c, uint64_t logical, uint64_t actual,
    uint64_t inside, uint64_t size, void *out) {
  uint32_t b = c->io->blocksize;
  if (inside >= b || size > b - inside || !tiff_raw_pair(c, logical, actual)) {
    return false;
  }
  uint64_t offset = actual * b + inside;
  if (offset >= c->io->image_size || size > c->io->image_size - offset) {
    return false;
  }
  if (!c->io->read(c->io->context, offset, size, out)) {
    c->retry = true;
    return false;
  }
  return true;
}

// Only explicitly requested metadata is read at the provisional anchor's
// displacement. No payload availability callback is fabricated by profiling.
static inline bool tiff_raw_metadata_actual(const TiffRawContext *c,
    uint64_t logical, uint64_t *actual) {
  if (logical < c->io->candidate->count) {
    *actual = c->io->candidate->map[logical];
  }
  else if (logical >= c->ifd_block && logical - c->ifd_block <= UINT64_MAX - c->anchor) {
    *actual = c->anchor + logical - c->ifd_block;
  }
  else if (logical < c->ifd_block && logical <= UINT64_MAX - c->state->header) {
    *actual = c->state->header + logical;
  }
  else {
    return false;
  }
  return true;
}

static inline bool tiff_raw_metadata(void *context, uint64_t offset, uint64_t size, void *out) {
  TiffRawContext *c = context;
  if (offset > c->io->maximum || size > c->io->maximum - offset) {
    return false;
  }
  // Repeated tag values may request the same availability range thousands of
  // times. Reuse only exact pairs captured during this profile, not byte reads.
  // Profiling ends with fresh reads/hashes and eligibility checks of every pair.
  if (!out && size) {
    const uint64_t first = offset / c->io->blocksize;
    const uint64_t last = (offset + size - 1) / c->io->blocksize;
    const uint64_t count = last - first + 1;
    uint32_t found = 0;
    if (count <= c->state->fixed_count) {
      for (uint32_t i = 0; i < c->state->fixed_count; i++) {
        if (!(i % 64) && !tiff_raw_tick(c)) {
          return false;
        }
        const TiffRawFixed *f = &c->state->fixed[i];
        if (f->logical < first || f->logical > last) {
          continue;
        }
        uint64_t actual;
        const uint64_t end = f->logical == last
            ? (offset + size - 1) % c->io->blocksize + 1 : c->io->blocksize;
        if (!tiff_raw_metadata_actual(c, f->logical, &actual) || actual != f->actual
            || actual >= tiff_raw_blocks(c->io->image_size, c->io->blocksize)
            || end > c->io->image_size - actual * c->io->blocksize) {
          break;
        }
        found++;
      }
      if (found == count) {
        return true;
      }
    }
  }
  while (size) {
    uint64_t logical = offset / c->io->blocksize, inside = offset % c->io->blocksize;
    uint64_t actual, take = c->io->blocksize - inside;
    if (!tiff_raw_metadata_actual(c, logical, &actual)) {
      return false;
    }
    if (take > size) {
      take = size;
    }
    if (!tiff_raw_physical(c, logical, actual, inside, take, out)) {
      return false;
    }
    uint32_t i = 0;
    while (i < c->state->fixed_count && c->state->fixed[i].logical != logical) {
      i++;
    }
    if (i == c->state->fixed_count) {
      if (i == TIFF_RAW_FIXED) {
        return false;
      }
      c->state->fixed[i] = (TiffRawFixed){.logical = logical, .actual = actual};
      c->state->fixed_count++;
    }
    offset += take;
    size -= take;
    if (out) {
      out = (uint8_t *)out + take;
    }
  }
  return true;
}
static inline bool tiff_raw_fixed_check(TiffRawContext *c, bool initialize) {
  uint8_t *block = malloc(c->io->blocksize);
  if (!block) {
    c->retry = true;
    return false;
  }
  bool ok = true;
  for (uint32_t i = 0; ok && i < c->state->fixed_count; i++) {
    TiffRawFixed *f = &c->state->fixed[i];
    uint64_t at = f->actual * c->io->blocksize;
    uint64_t take = at < c->io->image_size ? c->io->image_size - at : 0;
    if (take > c->io->blocksize) {
      take = c->io->blocksize;
    }
    uint8_t digest[32];
    ok = take && tiff_raw_physical(c, f->logical, f->actual, 0, take, block);
    if (ok && !tiff_raw_digest(block, (size_t)take, digest)) {
      c->retry = true;
      ok = false;
    }
    if (ok && initialize) {
      memcpy(f->digest, digest, 32);
    }
    else if (ok) {
      ok = memcmp(f->digest, digest, 32) == 0;
    }
  }
  free(block);
  return ok;
}
static inline bool tiff_raw_profile(TiffRawContext *c) {
  TiffInfo info;
  TiffParser capture;
  if (tiff_parse_core(tiff_raw_metadata, c, c->io->maximum, c->io->maximum,
        &info, true, &capture) != TIFF_PARSE_METADATA || info.structural_complete
      || info.image_ifds != 1) {
    return false;
  }
  // Linked metadata IFDs and out-of-line values passed the same graph/range
  // checks and fixed-pair capture. Opaque private semantics are not certified;
  // every raw reconstruction remains PROMISING, never VALIDATED.
  const TiffImageInfo *im = &info.images[0];
  if (im->compression != 1 || im->tiled || im->planar != 1 || im->predictor != 1
      || im->fill_order != 1 || !((im->samples == 1 && im->photometric <= 1)
      || (im->samples == 3 && im->photometric == 2)) || im->width > UINT64_MAX / im->samples) {
    return false;
  }
  for (uint16_t i = 0; i < im->samples; i++) {
    if (im->bits[i] != 8 || im->sample_format[i] != 1) {
      return false;
    }
  }
  TiffRawProfile p = {0};
  p.extent = info.referenced_extent;
  p.stride = im->width * im->samples;
  p.samples = im->samples;
  for (uint64_t i = 0; i < im->segment_count; i++) {
    uint8_t bytes[8];
    unsigned os = tiff_type_size(im->segment_offsets.type, info.bigtiff);
    unsigned cs = tiff_type_size(im->segment_counts.type, info.bigtiff);
    if (!os || os > 8 || !cs || cs > 8
        || !tiff_raw_metadata(c, im->segment_offsets.offset + i * os, os, bytes)) {
      return false;
    }
    uint64_t start = tiff_uint(bytes, (uint8_t)os, info.little_endian);
    if (!tiff_raw_metadata(c, im->segment_counts.offset + i * cs, cs, bytes)) {
      return false;
    }
    uint64_t length = tiff_uint(bytes, (uint8_t)cs, info.little_endian);
    if (i && start != p.end) {
      return false;
    }
    if (!i) {
      p.start = start;
    }
    p.end = start + length;
  }
  if (!p.stride || p.start >= p.end || p.end > p.extent
      || p.extent > c->io->maximum || p.extent < c->io->candidate->length) {
    return false;
  }
  c->state->profile = p;
  if (!tiff_raw_digest(&p, sizeof(p), c->state->profile_digest)) {
    c->retry = true;
    return false;
  }
  return tiff_raw_metadata_digest(c, &capture, c->state->metadata_digest)
      && tiff_raw_fixed_check(c, true);
}

// Bind alternate directory locations to all referenced metadata, including
// opaque tag values, without requiring unrelated pixels in their blocks to
// match. Physical fixed-pair hashes remain separate and are still rechecked.
static inline bool tiff_raw_metadata_digest(TiffRawContext *c,
    const TiffParser *parser, uint8_t out[32]) {
  EVP_MD_CTX *hash = EVP_MD_CTX_new();
  if (!hash) {
    c->retry = true;
    return false;
  }
  bool ok = EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1;
  if (!ok) {
    c->retry = true;
  }
  uint8_t bytes[4096];
  uint64_t hashed_end = 0;
  for (uint32_t i = 0; ok && i < parser->range_count; i++) {
    const TiffRange *range = &parser->ranges[i];
    if (range->payload) {
      continue;
    }
    if (!tiff_raw_tick(c)) {
      ok = false;
      break;
    }
    uint8_t encoded[16];
    for (unsigned j = 0; j < 8; j++) {
      encoded[j] = (uint8_t)(range->start >> (8 * j));
      encoded[j + 8] = (uint8_t)(range->end >> (8 * j));
    }
    ok = EVP_DigestUpdate(hash, encoded, sizeof(encoded)) == 1;
    if (!ok) {
      c->retry = true;
    }
    // Ranges are sorted. Shared/overlapping tag values must not multiply byte
    // hashing work; their individual bounds are still included above.
    uint64_t at = range->start > hashed_end ? range->start : hashed_end;
    for (; ok && at < range->end;) {
      const uint64_t take = range->end - at < sizeof(bytes) ? range->end - at : sizeof(bytes);
      ok = tiff_raw_metadata(c, at, take, bytes);
      if (ok && EVP_DigestUpdate(hash, bytes, (size_t)take) != 1) {
        c->retry = true;
        ok = false;
      }
      at += take;
    }
    if (range->end > hashed_end) {
      hashed_end = range->end;
    }
  }
  unsigned int n = 0;
  if (ok && (EVP_DigestFinal_ex(hash, out, &n) != 1 || n != 32)) {
    c->retry = true;
    ok = false;
  }
  EVP_MD_CTX_free(hash);
  return ok;
}

static inline bool tiff_raw_mapped(void *context, uint64_t offset, uint64_t size, void *out) {
  TiffRawContext *c = context;
  const TiffRawCandidate *p = c->io->candidate;
  uint64_t available = p->count + c->trial_blocks;
  if (offset > c->state->profile.extent || size > c->state->profile.extent - offset) {
    return false;
  }
  while (size) {
    uint64_t logical = offset / c->io->blocksize, inside = offset % c->io->blocksize;
    if (logical >= available) {
      return false;
    }
    uint64_t actual = logical < p->count ? p->map[logical]
        : c->trial_actual + logical - p->count;
    uint64_t take = c->io->blocksize - inside;
    if (take > size) {
      take = size;
    }
    if (!tiff_raw_physical(c, logical, actual, inside, take, out)) {
      return false;
    }
    offset += take;
    size -= take;
    if (out) {
      out = (uint8_t *)out + take;
    }
  }
  return true;
}

#include "tiff-edge.h"

// Bounded row prediction is ranking evidence only. Natural edges/noise may
// remain partial; no raster score establishes file authenticity.
static inline uint64_t tiff_raw_score(TiffRawContext *c, uint64_t logical) {
  const TiffRawProfile *p = &c->state->profile;
  const TiffRawCandidate *owner = c->io->candidate;
  uint64_t actual = logical < owner->count ? owner->map[logical]
      : c->trial_actual + logical - owner->count;
  if (!tiff_raw_pair(c, logical, actual)) {
    return UINT64_MAX;
  }
  uint64_t begin = logical * c->io->blocksize, end = begin + c->io->blocksize;
  if (end > p->end) {
    end = p->end;
  }
  if (begin < p->start) {
    begin = p->start;
  }
  // Only the first row across this physical boundary is join evidence.
  // Averaging a whole block rewards a smooth donor's unrelated interior.
  if (end > begin && end - begin > p->stride) {
    end = begin + p->stride;
  }
  if (begin >= end) {
    for (uint32_t i = 0; i < c->state->fixed_count; i++) {
      if (c->state->fixed[i].logical == logical) {
        return 0;
      }
    }
    return UINT64_MAX;
  }
  // Separate eligibility evidence for a repeatable prefix edge pattern.
  // This remains a raw-pixel hypothesis; no score authenticates the payload.
  uint64_t edge_cost = UINT64_MAX;
  const bool edge_model = tiff_edge_cost(c, logical, &edge_cost);
  if (c->paused || c->retry) {
    return UINT64_MAX;
  }
  if (edge_model) {
    return edge_cost;
  }
  uint64_t step = p->stride;
  if (begin - p->start < 2 * step) {
    step = p->samples;
  }
  if (begin - p->start < 2 * step) {
    begin = p->start + 2 * step;
  }
  uint64_t n = end > begin ? end - begin : 0;
  if (n < 4) {
    return UINT64_MAX;
  }
  if (n > 96) {
    n = 96;
  }
  uint64_t error = 0, baseline = 0;
  for (uint64_t i = 0; i < n; i++) {
    uint64_t at = begin + i * (end - begin) / n;
    uint8_t now, previous, before;
    if (!tiff_raw_mapped(c, at, 1, &now) || !tiff_raw_mapped(c, at - step, 1, &previous)
        || !tiff_raw_mapped(c, at - 2 * step, 1, &before)) {
      return UINT64_MAX;
    }
    int prediction = 2 * previous - before;
    if (prediction < 0) {
      prediction = 0;
    }
    if (prediction > 255) {
      prediction = 255;
    }
    error += (uint64_t)abs((int)now - prediction);
    baseline += (uint64_t)abs((int)previous - before);
  }
  return error <= n * 48 && error <= baseline * 3 + n * 8 ? error * 1024 / n : UINT64_MAX;
}

static inline void tiff_raw_scan_reset(TiffRawState *s) {
  s->phase = TIFF_RAW_SCAN;
  s->next_actual = 0;
  s->choice_count = s->eval_index = s->ambiguous = 0;
  s->eval_blocks = s->eval_cost = s->best_blocks = s->best_cost = s->best_actual = 0;
  memset(s->choices, 0, sizeof(s->choices));
}
static inline bool tiff_raw_sane(const TiffRawState *s, const TiffRawIO *io) {
  if (!s || s->version != TIFF_RAW_VERSION || s->image_size != io->image_size
      || s->maximum != io->maximum || s->blocksize != io->blocksize
      || memcmp(s->image_id, io->image_id, 32) || s->phase > TIFF_RAW_FINISH
      || s->fixed_count > TIFF_RAW_FIXED || s->choice_count > TIFF_RAW_CHOICES
      || s->eval_index > s->choice_count || s->eval_blocks > TIFF_RAW_LOOKAHEAD
      || s->best_blocks > TIFF_RAW_LOOKAHEAD || s->ambiguous > 1
      || s->next_anchor > tiff_raw_blocks(io->image_size, io->blocksize)
      || s->next_actual > tiff_raw_blocks(io->image_size, io->blocksize)
      || !s->prefix_length || s->prefix_length > io->maximum
      || !s->first_ifd || s->first_ifd >= io->maximum
      || s->eval_cost > TIFF_RAW_LOOKAHEAD * UINT64_C(48) * 1024
      || s->best_cost > 48 * 1024
      || (s->best_blocks && s->best_actual >= tiff_raw_blocks(io->image_size, io->blocksize))) {
    return false;
  }
  if (s->phase != TIFF_RAW_ANCHOR && (!s->profile.extent || s->profile.extent > io->maximum
      || s->profile.start >= s->profile.end || s->profile.end > s->profile.extent
      || s->prefix_length > s->profile.extent || !s->profile.stride
      || s->profile.stride > s->profile.end - s->profile.start
      || (s->profile.samples != 1 && s->profile.samples != 3))) {
    return false;
  }
  for (uint32_t i = 0; i < s->fixed_count; i++) {
    if (s->fixed[i].logical >= tiff_raw_blocks(io->maximum, io->blocksize)
        || s->fixed[i].actual >= tiff_raw_blocks(io->image_size, io->blocksize)) {
      return false;
    }
    for (uint32_t j = 0; j < i; j++) {
      if (s->fixed[i].logical == s->fixed[j].logical || s->fixed[i].actual == s->fixed[j].actual) {
        return false;
      }
    }
  }
  for (uint32_t i = 0; i < s->choice_count; i++) {
    if (s->choices[i].actual >= tiff_raw_blocks(io->image_size, io->blocksize)
        || s->choices[i].cost > 48 * 1024) {
      return false;
    }
  }
  return true;
}

// Check the owner against today's physical bytes. Equal cached bytes at a
// different physical map do not preserve a saved search cursor.
static inline bool tiff_raw_owner_check(TiffRawContext *c) {
  const TiffRawCandidate *p = c->io->candidate;
  uint8_t *block = malloc(c->io->blocksize);
  if (!block) {
    c->retry = true;
    return false;
  }
  bool ok = true;
  c->batch_pairs = true;
  for (uint64_t i = 0; ok && i < p->count; i++) {
    if (!(i % 64) && !tiff_raw_tick(c)) {
      ok = false;
      break;
    }
    uint64_t at = i * c->io->blocksize, take = p->length - at;
    if (take > c->io->blocksize) {
      take = c->io->blocksize;
    }
    ok = tiff_raw_physical(c, i, p->map[i], 0, take, block)
        && memcmp(block, p->data + at, (size_t)take) == 0;
  }
  c->batch_pairs = false;
  free(block);
  return ok;
}

// Final decoding reads the materialized owner already checked against disk.
// Keep bounded cancellation polls, then recheck every physical pair afterward.
// Search proposals still use mapped physical reads; no trial bytes enter here.
static inline bool tiff_raw_snapshot(void *context, uint64_t offset, uint64_t size, void *out);

static inline bool tiff_raw_snapshot(void *context, uint64_t offset, uint64_t size, void *out) {
  TiffRawContext *c = context;
  const TiffRawCandidate *p = c->io->candidate;
  if (c->trial_blocks || p->length != c->state->profile.extent
      || offset > p->length || size > p->length - offset) {
    return false;
  }
  do {
    if (!tiff_raw_tick(c)) {
      return false;
    }
    const uint64_t take = size > 4096 ? 4096 : size;
    if (out && take) {
      memcpy(out, p->data + offset, (size_t)take);
      out = (uint8_t *)out + take;
    }
    offset += take;
    size -= take;
  } while (size);
  return true;
}

static inline TiffRawResult tiff_raw_adopt(TiffRawContext *c) {
  TiffRawState *s = c->state;
  TiffRawCandidate *old = c->io->candidate;
  uint64_t total = tiff_raw_blocks(s->profile.extent, c->io->blocksize);
  if (!s->best_blocks || old->count >= total || s->best_blocks > total - old->count) {
    return TIFF_RAW_STALE;
  }
  TiffRawCandidate next = {0};
  next.count = old->count + s->best_blocks;
  next.length = next.count * c->io->blocksize;
  if (next.length > s->profile.extent) {
    next.length = s->profile.extent;
  }
  next.map = malloc((size_t)next.count * sizeof(*next.map));
  next.data = malloc((size_t)next.length);
  if (!next.map || !next.data) {
    free(next.map);
    free(next.data);
    return TIFF_RAW_RETRY;
  }
  c->trial_actual = s->best_actual;
  c->trial_blocks = s->best_blocks;
  bool ok = tiff_raw_fixed_check(c, false);
  c->batch_pairs = true;
  for (uint64_t i = 0; ok && i < next.count; i++) {
    if (!(i % 64) && !tiff_raw_tick(c)) {
      ok = false;
      break;
    }
    next.map[i] = i < old->count ? old->map[i] : s->best_actual + i - old->count;
    uint64_t at = i * c->io->blocksize, take = next.length - at;
    if (take > c->io->blocksize) {
      take = c->io->blocksize;
    }
    ok = tiff_raw_physical(c, i, next.map[i], 0, take, next.data + at);
    // Existing pairs were checked for uniqueness while indexing the owner.
    // The added run is strictly consecutive, and pair() rejects any collision
    // with that owner or the fixed metadata positions.
  }
  c->batch_pairs = false;
  uint8_t bytes[32], map[32];
  ok = ok && !memcmp(next.data, old->data, (size_t)old->length)
      && tiff_raw_binding(c, &next, bytes, map) && tiff_raw_fixed_check(c, false);
  c->batch_pairs = true;
  for (uint64_t i = 0; ok && i < next.count; i++) {
    ok = (i % 64 || tiff_raw_tick(c)) && tiff_raw_pair(c, i, next.map[i]);
  }
  c->batch_pairs = false;
  if (!ok) {
    free(next.map);
    free(next.data);
    if (!c->paused && !c->retry) {
      tiff_raw_scan_reset(s);
    }
    return c->paused ? TIFF_RAW_PAUSED : c->retry ? TIFF_RAW_RETRY : TIFF_RAW_PARTIAL;
  }
  if (c->io->adopt && !c->io->adopt(c->io->context, &next)) {
    free(next.map);
    free(next.data);
    return TIFF_RAW_RETRY;
  }
  free(old->map);
  free(old->data);
  *old = next;
  s->prefix_length = next.length;
  memcpy(s->prefix_digest, bytes, 32);
  memcpy(s->map_digest, map, 32);
  tiff_raw_scan_reset(s);
  if (next.length == s->profile.extent) {
    s->phase = TIFF_RAW_FINISH;
  }
  c->trial_blocks = 0;
  return TIFF_RAW_PARTIAL;
}

// Finite per-call work budget, no truth cuts/filenames, fixed numeric state.
// PAUSED/RETRY do not consume an unfinished proposal. Prefix adoption commits
// its bytes and map before new durable prefix/cursors, never the reverse.
static inline TiffRawResult tiff_raw_search_indexed(TiffRawContext context) {
  TiffRawContext c = context;
  TiffRawIO *io = c.io;
  TiffRawState *s = c.state;
  uint8_t bytes[32], map[32];
  if (!tiff_raw_binding(&c, io->candidate, bytes, map)) {
    return c.paused ? TIFF_RAW_PAUSED : TIFF_RAW_RETRY;
  }
  if (!s->version) {
    TiffInfo info;
    tiff_parse(io->candidate->data, io->candidate->length, io->maximum, &info);
    if (!info.header_valid || !info.first_ifd_offset) {
      return TIFF_RAW_PARTIAL;
    }
    memset(s, 0, sizeof(*s));
    s->version = TIFF_RAW_VERSION;
    s->header = io->candidate->map[0];
    s->image_size = io->image_size;
    s->maximum = io->maximum;
    s->blocksize = io->blocksize;
    s->first_ifd = info.first_ifd_offset;
    s->prefix_length = io->candidate->length;
    memcpy(s->image_id, io->image_id, 32);
    memcpy(s->prefix_digest, bytes, 32);
    memcpy(s->map_digest, map, 32);
  }
  if (!tiff_raw_sane(s, io) || s->prefix_length != io->candidate->length
      || s->header != io->candidate->map[0] || memcmp(s->prefix_digest, bytes, 32)
      || memcmp(s->map_digest, map, 32)) {
    return TIFF_RAW_STALE;
  }
  if (!tiff_raw_owner_check(&c)) {
    return c.paused ? TIFF_RAW_PAUSED : c.retry ? TIFF_RAW_RETRY : TIFF_RAW_STALE;
  }
  if (s->phase != TIFF_RAW_ANCHOR) {
    if (!tiff_raw_digest(&s->profile, sizeof(s->profile), bytes)) {
      return TIFF_RAW_RETRY;
    }
    if (memcmp(bytes, s->profile_digest, 32) || !tiff_raw_fixed_check(&c, false)) {
      return c.paused ? TIFF_RAW_PAUSED : c.retry ? TIFF_RAW_RETRY : TIFF_RAW_STALE;
    }
    // Discard only unfinished proposal work after changed coverage. Keep the
    // already materialized owner and its byte/map identity untouched.
    for (uint32_t i = 0; i < s->choice_count; i++) {
      uint64_t count = i == s->eval_index ? s->eval_blocks : 1;
      if (!count) {
        count = 1;
      }
      for (uint64_t j = 0; j < count; j++) {
        if (!tiff_raw_pair(&c, io->candidate->count + j, s->choices[i].actual + j)) {
          if (c.paused) {
            return TIFF_RAW_PAUSED;
          }
          tiff_raw_scan_reset(s);
          return TIFF_RAW_PARTIAL;
        }
      }
    }
  }
  uint64_t image_blocks = tiff_raw_blocks(io->image_size, io->blocksize);
  while (tiff_raw_tick(&c)) {
    if (s->phase == TIFF_RAW_ANCHOR) {
      if (s->next_anchor == image_blocks) {
        return TIFF_RAW_PARTIAL;
      }
      TiffRawState proposal = *s;
      proposal.fixed_count = 0;
      c.state = &proposal;
      c.anchor = s->next_anchor;
      c.ifd_block = s->first_ifd / io->blocksize;
      bool ok = tiff_raw_profile(&c);
      c.state = s;
      if (c.paused) {
        return TIFF_RAW_PAUSED;
      }
      if (c.retry) {
        return TIFF_RAW_RETRY;
      }
      s->next_anchor++;
      if (ok && (!s->profile.extent
          || (!memcmp(&s->profile, &proposal.profile, sizeof(s->profile))
              && !memcmp(s->metadata_digest, proposal.metadata_digest, 32)))) {
        proposal.next_anchor = s->next_anchor;
        *s = proposal;
        tiff_raw_scan_reset(s);
        if (s->prefix_length == s->profile.extent) {
          s->phase = TIFF_RAW_FINISH;
        }
      }
      continue;
    }
    uint64_t left = tiff_raw_blocks(s->profile.extent, io->blocksize) - io->candidate->count;
    if (s->phase == TIFF_RAW_SCAN) {
      if (!left) {
        s->phase = TIFF_RAW_FINISH;
        continue;
      }
      if (s->next_actual == image_blocks) {
        s->phase = TIFF_RAW_EVALUATE;
        continue;
      }
      // Prefer a plausible eligible physical continuation before considering
      // alternatives. This is speculative placement, never validation.
      uint64_t continuation = io->candidate->map[io->candidate->count - 1] + 1;
      uint64_t actual = s->next_actual;
      if (continuation < image_blocks) {
        actual = !s->next_actual ? continuation : s->next_actual <= continuation
            ? s->next_actual - 1 : s->next_actual;
      }
      c.trial_actual = actual;
      c.trial_blocks = 1;
      uint64_t cost = tiff_raw_score(&c, io->candidate->count);
      if (c.paused) {
        return TIFF_RAW_PAUSED;
      }
      if (c.retry) {
        return TIFF_RAW_RETRY;
      }
      s->next_actual++;
      if (cost == UINT64_MAX) {
        continue;
      }
      if (s->next_actual == 1 && actual == continuation) {
        s->choices[0] = (TiffRawChoice){actual, cost};
        s->choice_count = 1;
        s->phase = TIFF_RAW_EVALUATE;
        continue;
      }
      uint32_t i = 0;
      while (i < s->choice_count && s->choices[i].cost <= cost) {
        i++;
      }
      if (i < TIFF_RAW_CHOICES) {
        if (s->choice_count < TIFF_RAW_CHOICES) {
          s->choice_count++;
        }
        for (uint32_t j = s->choice_count - 1; j > i; j--) {
          s->choices[j] = s->choices[j - 1];
        }
        s->choices[i] = (TiffRawChoice){actual, cost};
      }
      continue;
    }
    if (s->phase == TIFF_RAW_EVALUATE) {
      if (s->eval_index == s->choice_count) {
        if (!s->best_blocks) {
          // A directory block may contain incompatible donor pixels while its
          // metadata is identical. At that boundary only, continue the saved
          // anchor scan without discarding or remapping the recovered prefix.
          if (io->candidate->count == s->first_ifd / io->blocksize
              && s->next_anchor < image_blocks) {
            s->phase = TIFF_RAW_ANCHOR;
            s->fixed_count = 0;
            continue;
          }
          return TIFF_RAW_PARTIAL;
        }
        if (s->ambiguous) {
          return TIFF_RAW_AMBIGUOUS;
        }
        s->phase = TIFF_RAW_COMMIT;
        continue;
      }
      c.trial_actual = s->choices[s->eval_index].actual;
      c.trial_blocks = s->eval_blocks + 1;
      uint64_t cost = s->eval_blocks < left && s->eval_blocks < TIFF_RAW_LOOKAHEAD
          ? tiff_raw_score(&c, io->candidate->count + s->eval_blocks) : UINT64_MAX;
      if (c.paused) {
        return TIFF_RAW_PAUSED;
      }
      if (c.retry) {
        return TIFF_RAW_RETRY;
      }
      if (cost != UINT64_MAX) {
        s->eval_blocks++;
        s->eval_cost += cost;
        continue;
      }
      uint64_t average = s->eval_blocks ? s->eval_cost / s->eval_blocks : UINT64_MAX;
      if (s->eval_blocks > s->best_blocks || (s->eval_blocks == s->best_blocks
          && s->eval_blocks && average < s->best_cost)) {
        s->best_actual = c.trial_actual;
        s->best_blocks = s->eval_blocks;
        s->best_cost = average;
        s->ambiguous = 0;
      }
      else if (s->eval_blocks && s->eval_blocks == s->best_blocks && average == s->best_cost
          && s->best_actual != c.trial_actual) {
        s->ambiguous = 1;
      }
      s->eval_index++;
      s->eval_blocks = s->eval_cost = 0;
      continue;
    }
    if (s->phase == TIFF_RAW_COMMIT) {
      TiffRawResult adopted = tiff_raw_adopt(&c);
      if (adopted != TIFF_RAW_PARTIAL || s->phase == TIFF_RAW_SCAN) {
        return adopted;
      }
      continue;
    }
    c.trial_blocks = 0;
    TiffInfo info;
    TiffParseResult result = tiff_parse_reader(tiff_raw_snapshot, &c,
        s->profile.extent, io->maximum, &info);
    TiffDecodeLimits limits = tiff_decode_limits();
    if (result != TIFF_PARSE_COMPLETE || info.referenced_extent != s->profile.extent
        || tiff_decode_reader(tiff_raw_snapshot, &c, &info, &limits) != TIFF_PARSE_COMPLETE
        || !info.payload_decoded || !tiff_raw_fixed_check(&c, false)
        || !tiff_raw_owner_check(&c)) {
      return c.paused ? TIFF_RAW_PAUSED : c.retry ? TIFF_RAW_RETRY : TIFF_RAW_PARTIAL;
    }
    return TIFF_RAW_COMPLETE_PROMISING;
  }
  return TIFF_RAW_PAUSED;
}

// Eight stable byte-radix passes bound construction independently of physical
// block values. Two slot arrays require at most16MiB together; the scratch
// array is freed before search. Poll every256 construction entries (at most
//73728 ticks at maximum geometry), and every64 owner/materialization pairs.
// The admitted owner is exclusive and append-only throughout this invocation.
// Search proposals retain their ordinary per-read work/cancellation checks.
static inline TiffRawResult tiff_raw_make_index(TiffRawContext *context) {
  TiffRawContext c = *context;
  TiffRawIO *io = c.io;
  if (c.used_slots || !io->candidate->count
      || io->candidate->count > TIFF_RAW_MAX_BYTES / 64) {
    return TIFF_RAW_STALE;
  }
  c.used_count = io->candidate->count;
  c.used_slots = malloc((size_t)c.used_count * sizeof(*c.used_slots));
  uint64_t *scratch = malloc((size_t)c.used_count * sizeof(*scratch));
  TiffRawResult result = TIFF_RAW_STALE;
  if (!c.used_slots || !scratch) {
    result = TIFF_RAW_RETRY;
    goto done;
  }
  for (uint64_t i = 0; i < c.used_count; i++) {
    if (!(i % 256) && !tiff_raw_tick(&c)) {
      result = TIFF_RAW_PAUSED;
      goto done;
    }
    const uint64_t actual = io->candidate->map[i];
    if (actual >= tiff_raw_blocks(io->image_size, io->blocksize)) {
      goto done;
    }
    c.used_slots[i] = i + 1;
  }
  for (unsigned pass = 0; pass < 8; pass++) {
    uint64_t bins[256] = {0};
    const unsigned shift = pass * 8;
    for (uint64_t i = 0; i < c.used_count; i++) {
      if (!(i % 256) && !tiff_raw_tick(&c)) {
        result = TIFF_RAW_PAUSED;
        goto done;
      }
      const uint64_t actual = io->candidate->map[c.used_slots[i] - 1];
      bins[(actual >> shift) & 255]++;
    }
    uint64_t position = 0;
    for (unsigned i = 0; i < 256; i++) {
      const uint64_t count = bins[i];
      bins[i] = position;
      position += count;
    }
    for (uint64_t i = 0; i < c.used_count; i++) {
      if (!(i % 256) && !tiff_raw_tick(&c)) {
        result = TIFF_RAW_PAUSED;
        goto done;
      }
      const uint64_t actual = io->candidate->map[c.used_slots[i] - 1];
      scratch[bins[(actual >> shift) & 255]++] = c.used_slots[i];
    }
    uint64_t *previous = c.used_slots;
    c.used_slots = scratch;
    scratch = previous;
  }
  for (uint64_t i = 0; i < c.used_count; i++) {
    if (!(i % 256) && !tiff_raw_tick(&c)) {
      result = TIFF_RAW_PAUSED;
      goto done;
    }
    if (i && io->candidate->map[c.used_slots[i] - 1]
        == io->candidate->map[c.used_slots[i - 1] - 1]) {
      goto done;
    }
  }
  free(scratch);
  scratch = NULL;
  *context = c;
  return TIFF_RAW_PARTIAL;
done:
  free(scratch);
  free(c.used_slots);
  context->remaining = c.remaining;
  context->paused = c.paused;
  return result;
}

static inline TiffRawResult tiff_raw_search(TiffRawIO *io, TiffRawState *s, uint64_t budget) {
  if (!io || !s || !io->candidate || !io->read || !io->status || io->blocksize < 64
      || io->blocksize > 65536 || !io->image_size || io->image_size > INT64_MAX
      || !io->maximum || io->maximum > TIFF_RAW_MAX_BYTES
      || !io->candidate->length || io->candidate->length > io->maximum
      || io->candidate->count != tiff_raw_blocks(io->candidate->length, io->blocksize)
      || !io->candidate->map || !io->candidate->data) {
    return TIFF_RAW_STALE;
  }
  TiffRawContext c = {.io = io, .state = s, .remaining = budget};
  if (!tiff_raw_tick(&c)) {
    return TIFF_RAW_PAUSED;
  }
  TiffRawResult result = tiff_raw_make_index(&c);
  if (result == TIFF_RAW_PARTIAL) {
    result = tiff_raw_search_indexed(c);
  }
  free(c.used_slots);
  return result;
}

#include "tiff-native-lookahead.h"
#endif

#if defined(SCALPEL_H)

static inline void tiff_file_validate(char *data, uint64_t length, bool *validates,
                                      uint64_t *validates_to, bool *promising,
                                      uint32_t needleidx, uint32_t blocksize,
                                      void *carvehashkey);
static inline void tiff_candidate_validate(CarveInfo *candidate, bool *validates,
                                           uint64_t *validates_to, bool *promising);
static inline uint64_t tiff_retained_raw_prefix(CarveInfo *candidate);

static inline void tiff_file_validate(char *data, uint64_t length, bool *validates,
                                      uint64_t *validates_to, bool *promising,
                                      uint32_t needleidx, uint32_t blocksize,
                                      void *carvehashkey) {
  (void)blocksize;
  (void)carvehashkey;
  *validates = false;
  *validates_to = 0;
  *promising = false;
  TiffInfo info;
  TiffParseResult result = tiff_validate((const uint8_t *)data, length,
      scalpel_state.search_specs[needleidx].MAXIMUMSIZE, &info, NULL);
  if (result == TIFF_PARSE_COMPLETE && info.payload_decoded
      && info.referenced_extent && info.referenced_extent <= length) {
    *validates = true;
    *validates_to = info.referenced_extent - 1;
  }
  else if (info.header_valid && (result == TIFF_PARSE_PARTIAL || result == TIFF_PARSE_DAMAGED
                                 || result == TIFF_PARSE_LIMIT || result == TIFF_PARSE_UNSUPPORTED)) {
    *promising = true;
    // The bytes at a logical IFD offset may belong to another file until
    // placement is recovered. Their limit/type failure cannot disprove a seed.
    // No speculative prefix proof is inferred from a distant IFD pointer.
    // Fragment recovery needs a type-specific reassembler, not blind LR growth.
    *validates_to = info.bigtiff ? 15 : 7;
  }
}

static inline void tiff_candidate_validate(CarveInfo *candidate, bool *validates,
                                           uint64_t *validates_to, bool *promising) {
  if (!*validates) {
    if (*promising) {
      const uint64_t retained = tiff_retained_raw_prefix(candidate);
      if (retained && retained - 1 > *validates_to) {
        *validates_to = retained - 1;
      }
    }
    return;
  }
  if (!candidate || !candidate->b || !scalpel_state.blocksize
      || *validates_to == UINT64_MAX) {
    *validates = false;
    *promising = false;
    return;
  }
  const uint64_t length = *validates_to + 1;
  if (length > blockvector_get_data_length(candidate->b)) {
    *validates = false;
    *promising = false;
    return;
  }
  TiffInfo info;
  if (tiff_parse((const uint8_t *)blockvector_get_data_pointer(candidate->b),
      length, scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE,
      &info) != TIFF_PARSE_COMPLETE || info.referenced_extent != length) {
    *validates = false;
    *promising = false;
    return;
  }
  const uint64_t blocks = CEILDIV(length, scalpel_state.blocksize);
  if (blocks > blockvector_get_num_blocks(candidate->b)) {
    *validates = false;
    *promising = true;
    return;
  }
  int64_t previous = -1;
  for (uint64_t i = 0; i < blocks; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    if (actual < 0 || (info.has_uncompressed_payload && i
        && (previous == INT64_MAX || actual != previous + 1))) {
      *validates = false;
      *promising = true;
      return;
    }
    previous = actual;
  }
}

#define TIFF_SEARCH_MAGIC UINT64_C(0x5449464653524335)
#define TIFF_SEARCH_MAX_PROBES 4096U
#define TIFF_SEARCH_MAX_TRIALS 262144U

// One block-boundary discontinuity. Logical offsets are constraints from the
// TIFF, never physical provenance. Only the selected two physical runs supply
// bytes; gaps are not synthesized. Search state contains no library handles.
typedef struct TiffFragmentView {
  uint64_t header;
  uint64_t anchor;
  uint64_t ifd_block;
  uint64_t split;
  uint64_t maximum;
  uint32_t blocksize;
  uint64_t retained_blocks;
  TiffReadWork *work;
} TiffFragmentView;

typedef struct TiffRasterProfile {
  uint64_t start;
  uint64_t end;
  uint64_t stride;
  uint16_t samples;
  bool compressed;
} TiffRasterProfile;

typedef struct TiffSearchState {
  uint64_t magic;
  uint64_t header;
  uint64_t image_size;
  uint64_t maximum;
  uint64_t first_ifd;
  uint64_t segment_offset;
  uint64_t metadata_end;
  uint32_t segment_index;
  uint8_t metadata_digest[32];
  uint64_t prefix_length;
  uint64_t next_anchor;
  uint64_t active_anchor;
  uint64_t next_split;
  uint64_t best_anchor;
  uint64_t best_split;
  uint64_t best_extent;
  uint64_t best_cost;
  uint32_t blocksize;
  uint32_t probes;
  uint32_t trials;
  uint8_t header_bytes[16];
  uint8_t header_size;
  uint8_t raw_phase;
  TiffRawState raw;
  TiffLookaheadProgress lookahead;
} TiffSearchState;

static inline uint64_t tiff_search_anchor_offset(const TiffSearchState *saved) {
  return saved->segment_offset ? saved->segment_offset : saved->first_ifd;
}

static inline uint64_t tiff_search_first_split(const TiffSearchState *saved) {
  return saved->segment_offset ? CEILDIV(saved->metadata_end, saved->blocksize) : 1;
}

static inline bool tiff_fragment_actual(const TiffFragmentView *view, uint64_t logical,
                                         uint64_t *actual);
static inline bool tiff_fragment_read(void *context, uint64_t offset, uint64_t size,
                                       void *destination);
static inline bool tiff_fragment_shape(const TiffFragmentView *view, uint64_t extent);
static inline bool tiff_fragment_profile(TiffFragmentView *view, const TiffInfo *info,
                                          TiffRasterProfile *profile);
static inline uint64_t tiff_fragment_cost(TiffFragmentView *view,
                                          const TiffRasterProfile *profile);
static inline bool tiff_fragment_probe(const TiffSearchState *saved, uint64_t anchor);
static inline TiffParseResult tiff_fragment_parse(TiffFragmentView *view, TiffInfo *info);
static inline TiffParseResult tiff_fragment_decode(TiffFragmentView *view, TiffInfo *info,
                                                   const TiffDecodeLimits *limits);
static inline bool tiff_fragment_layout(const TiffSearchState *saved, uint64_t anchor,
                                         uint64_t split, TiffInfo *info,
                                         TiffRasterProfile *profile, TiffReadWork *work);
static inline bool tiff_fragment_materialize(CarveInfo *candidate,
                                              TiffFragmentView *view, uint64_t extent);
static inline uint64_t tiff_fragment_prefix(CarveInfo *candidate, uint64_t maximum);
static inline void tiff_fragment_keep_mapped(CarveInfo **candidate, uint64_t maximum);
static inline bool tiff_search_sane(const TiffSearchState *saved);
static inline void tiff_search_reset(TiffSearchState *saved);
static inline void tiff_reassembly(ThreadWork *work, CarveInfo **candidate,
                                    uuid_string_t uuidp, uuid_string_t uuidc);
static inline bool tiff_serialize_carve_state(void **state, FILE *fp, StateSerialization mode);
static inline void *tiff_clone_carve_state(const void *state);
static inline void tiff_free_carve_state(void **state);
static inline size_t tiff_sizeof_carve_state(const void *state);

static inline bool tiff_fragment_actual(const TiffFragmentView *view, uint64_t logical,
                                         uint64_t *actual) {
  uint64_t base = view->header;
  uint64_t delta = logical;
  if (logical >= view->split) {
    base = view->anchor;
    if (logical < view->ifd_block) {
      delta = view->ifd_block - logical;
      if (delta > base) {
        return false;
      }
      *actual = base - delta;
      return *actual <= INT64_MAX;
    }
    delta = logical - view->ifd_block;
  }
  if (base > INT64_MAX || delta > (uint64_t)INT64_MAX - base) {
    return false;
  }
  *actual = base + delta;
  return true;
}

// Check coverage/window eligibility even for check-only reads. Do not consult
// apparent mappings until the physical index has passed its image bounds.
static inline bool tiff_fragment_read(void *context, uint64_t offset, uint64_t size,
                                       void *destination) {
  const TiffFragmentView *view = (const TiffFragmentView *)context;
  const uint64_t image_size = filemirror_filesize(scalpel_state.filemirror);
  if (!view->blocksize || offset > view->maximum || size > view->maximum - offset
      || (destination && size > SIZE_MAX)
      || view->maximum > INT64_MAX
      || view->split > CEILDIV(view->maximum, view->blocksize)) {
    return false;
  }
  if (view->work && !tiff_read_charge(view->work, offset, size, view->blocksize)) {
    return false;
  }
  uint8_t *out = (uint8_t *)destination;
  while (size) {
    uint64_t actual;
    const uint64_t inside = offset % view->blocksize;
    if (!tiff_fragment_actual(view, offset / view->blocksize, &actual)
        || actual >= CEILDIV(image_size, view->blocksize)) {
      return false;
    }
    const uint64_t start = actual * view->blocksize + inside;
    uint64_t need = size;
    const uint64_t boundary = view->split * view->blocksize;
    if (offset < boundary && need > boundary - offset) {
      need = boundary - offset;
    }
    if (start >= image_size || need > image_size - start) {
      return false;
    }
    const uint64_t last = (start + need - 1) / view->blocksize;
    for (uint64_t block = actual; block <= last; block++) {
      const uint64_t logical = offset / view->blocksize + block - actual;
      const bool retained = logical < view->retained_blocks
          && block == view->header + logical;
      if (!retained && filemirror_actual_block_covered(scalpel_state.filemirror,
                                                       (int64_t)block)) {
        return false;
      }
    }
    uint64_t available = 0;
    const char *bytes = filemirror_physical_view(scalpel_state.filemirror,
                                                 start, need, &available);
    if (!bytes || available != need) {
      return false;
    }
    if (out) {
      memcpy(out, bytes, (size_t)need);
      out += need;
    }
    offset += need;
    size -= need;
  }
  return true;
}

// Reject duplicate physical blocks, even when the duplicated bytes would be
// outside referenced payloads. Full materialization must contain no holes.
static inline bool tiff_fragment_shape(const TiffFragmentView *view, uint64_t extent) {
  if (!view->blocksize || !extent || extent > view->maximum || extent > SIZE_MAX) {
    return false;
  }
  const uint64_t blocks = CEILDIV(extent, view->blocksize);
  if (!view->split || view->split > blocks) {
    return false;
  }
  uint64_t last;
  if (!tiff_fragment_actual(view, view->split - 1, &last)) {
    return false;
  }
  if (view->split < blocks) {
    uint64_t start, end;
    if (!tiff_fragment_actual(view, view->split, &start)
        || !tiff_fragment_actual(view, blocks - 1, &end)
        || (start <= last && view->header <= end)) {
      return false;
    }
  }
  return true;
}

// Raw seams need a directly comparable raster. Compressed layouts instead
// require successful strict decoding of every referenced image segment.
static inline bool tiff_fragment_profile(TiffFragmentView *view, const TiffInfo *info,
                                          TiffRasterProfile *profile) {
  if (info->image_ifds != 1) {
    return false;
  }
  const TiffImageInfo *image = &info->images[0];
  if (image->compression != 1) {
    if (!TIFFIsCODECConfigured(image->compression)) {
      return false;
    }
    *profile = (TiffRasterProfile){.start = UINT64_MAX, .compressed = true};
  }
  else {
    if (image->tiled || image->planar != 1
        || image->predictor != 1 || image->fill_order != 1
        || !((image->samples == 1 && image->photometric <= 1)
              || (image->samples == 3 && image->photometric == 2))
        || image->width > UINT64_MAX / image->samples) {
      return false;
    }
    for (uint32_t i = 0; i < image->samples; i++) {
      if (image->bits[i] != 8 || image->sample_format[i] != 1) {
        return false;
      }
    }
    *profile = (TiffRasterProfile){.stride = image->width * image->samples,
                                   .samples = image->samples};
  }
  const TiffField *offsets = &image->segment_offsets;
  const TiffField *counts = &image->segment_counts;
  const uint8_t osize = tiff_type_size(offsets->type, info->bigtiff);
  const uint8_t csize = tiff_type_size(counts->type, info->bigtiff);
  if (!osize || osize > 8 || !csize || csize > 8) {
    return false;
  }
  for (uint64_t i = 0; i < image->segment_count; i++) {
    uint8_t bytes[8];
    if (!tiff_fragment_read(view, offsets->offset + i * osize, osize, bytes)) {
      return false;
    }
    const uint64_t start = tiff_uint(bytes, osize, info->little_endian);
    if (!tiff_fragment_read(view, counts->offset + i * csize, csize, bytes)) {
      return false;
    }
    const uint64_t size = tiff_uint(bytes, csize, info->little_endian);
    if (profile->compressed) {
      if (start < profile->start) {
        profile->start = start;
      }
    }
    else if (!i) {
      profile->start = start;
    }
    else if (start != profile->end) {
      return false;
    }
    if (start > view->maximum || size > view->maximum - start) {
      return false;
    }
    if (start + size > profile->end) {
      profile->end = start + size;
    }
  }
  return (profile->compressed || profile->stride) && profile->start < profile->end;
}

// Compare corresponding pixels above the seam against the same local
// vertical variation before it. This is ranking evidence, not authenticity.
static inline uint64_t tiff_fragment_cost(TiffFragmentView *view,
                                          const TiffRasterProfile *profile) {
  if (!profile->stride || profile->stride > view->maximum / 2
      || view->split > view->maximum / view->blocksize) {
    return UINT64_MAX;
  }
  uint64_t seam = view->split * view->blocksize;
  if (seam < profile->start || seam - profile->start < 2 * profile->stride
      || seam >= profile->end) {
    return UINT64_MAX;
  }
  const uint64_t misalign = (seam - profile->start) % profile->samples;
  if (misalign) {
    seam += profile->samples - misalign;
  }
  uint64_t span = profile->end - seam;
  if (span > profile->stride) {
    span = profile->stride;
  }
  const uint64_t pixels = span / profile->samples;
  if (pixels < 8) {
    return UINT64_MAX;
  }
  const uint64_t samples = pixels < 64 ? pixels : 64;
  uint64_t error = 0, baseline = 0;
  for (uint64_t i = 0; i < samples; i++) {
    const uint64_t at = seam + (i * pixels / samples) * profile->samples;
    uint8_t current[3], previous[3], before[3];
    if (!tiff_fragment_read(view, at, profile->samples, current)
        || !tiff_fragment_read(view, at - profile->stride, profile->samples, previous)
        || !tiff_fragment_read(view, at - 2 * profile->stride, profile->samples, before)) {
      return UINT64_MAX;
    }
    for (uint16_t c = 0; c < profile->samples; c++) {
      const int32_t delta = (int32_t)current[c] - previous[c];
      const int32_t local = (int32_t)previous[c] - before[c];
      error += (uint64_t)(delta < 0 ? -delta : delta);
      baseline += (uint64_t)(local < 0 ? -local : local);
    }
  }
  const uint64_t count = samples * profile->samples;
  if (error > count * 48 || error > baseline * 3 + count * 8) {
    return UINT64_MAX;
  }
  return error * 1024 / count;
}

// Cheap rejection only. Acceptance always runs the same checked IFD graph
// parser; this probe neither infers an extent nor accepts directory contents.
static inline bool tiff_fragment_probe(const TiffSearchState *saved, uint64_t anchor) {
  const bool big = saved->header_size == 16;
  const uint64_t start = anchor * saved->blocksize
      + tiff_search_anchor_offset(saved) % saved->blocksize;
  uint64_t available = 0;
  const uint64_t need = big ? 10 : 4;
  if (start >= saved->image_size || need > saved->image_size - start) {
    return false;
  }
  for (uint64_t block = anchor; block <= (start + need - 1) / saved->blocksize; block++) {
    if (filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)block)) {
      return false;
    }
  }
  const uint8_t *bytes = (const uint8_t *)filemirror_physical_view(
      scalpel_state.filemirror, start, need, &available);
  if (!bytes || available != need) {
    return false;
  }
  if (saved->segment_offset) {
    // Codec-specific guesses are deliberately avoided here: fill order and
    // legal stream variants vary. The bounded segment decoder rejects trials.
    return true;
  }
  const bool little = saved->header_bytes[0] == 'I';
  const uint64_t entries = tiff_uint(bytes, big ? 8 : 2, little);
  const uint64_t tag = tiff_uint(bytes + (big ? 8 : 2), 2, little);
  return entries >= 6 && entries <= 4096 && tag && tag <= 256;
}

static inline TiffParseResult tiff_fragment_parse(TiffFragmentView *view, TiffInfo *info) {
  TiffParseResult result = tiff_parse_reader(tiff_fragment_read, view, view->maximum,
                                             view->maximum, info);
  if (view->work && (view->work->limited || info->read_limited)) {
    view->work->limited = true;
    info->read_limited = true;
    return TIFF_PARSE_LIMIT;
  }
  return result;
}

static inline TiffParseResult tiff_fragment_decode(TiffFragmentView *view, TiffInfo *info,
                                                   const TiffDecodeLimits *limits) {
  TiffParseResult result = tiff_decode_reader(tiff_fragment_read, view, info, limits);
  if (view->work && view->work->limited) {
    info->read_limited = true;
    info->payload_decoded = false;
    return TIFF_PARSE_LIMIT;
  }
  return result;
}

static inline bool tiff_fragment_layout(const TiffSearchState *saved, uint64_t anchor,
                                         uint64_t split, TiffInfo *info,
                                         TiffRasterProfile *profile, TiffReadWork *work) {
  TiffFragmentView view = {saved->header, anchor, tiff_search_anchor_offset(saved) / saved->blocksize,
                            split, saved->maximum, saved->blocksize,
                            CEILDIV(saved->prefix_length, saved->blocksize), work};
  TiffParseResult result = tiff_fragment_parse(&view, info);
  return result == TIFF_PARSE_COMPLETE && tiff_fragment_profile(&view, info, profile);
}

// Front metadata is held in the first run. A later independent compressed
// segment can locate the other run even when the first IFD is in block zero.
// Bind saved negative trials to these exact metadata bytes across restores.
static inline bool tiff_front_profile(TiffSearchState *saved, TiffInfo *info) {
  TiffReadWork work = {TIFF_READ_MAX_WORK, false};
  TiffFragmentView view = {saved->header, 0, 0,
      CEILDIV(saved->maximum, saved->blocksize), saved->maximum, saved->blocksize,
      CEILDIV(saved->prefix_length, saved->blocksize), &work};
  TiffRasterProfile profile;
  if (tiff_parse_core(tiff_fragment_read, &view, saved->maximum, saved->maximum,
        info, true, NULL) != TIFF_PARSE_METADATA
      || !tiff_fragment_profile(&view, info, &profile) || !profile.compressed
      || !info->metadata_end || info->metadata_end > profile.start) {
    return false;
  }
  const TiffImageInfo *image = &info->images[0];
  // LZW and PackBits can accept mixtures of unrelated literal payloads with
  // identical geometry. Decoder success alone cannot link their fragments.
  // Enable this new anchoring path only for checksum-bearing Deflate streams;
  // the final trial must cross one of those streams, not join between them.
  if (image->compression != 8 && image->compression != 32946) {
    return false;
  }
  const uint8_t osize = tiff_type_size(image->segment_offsets.type, info->bigtiff);
  uint64_t latest = 0;
  uint32_t index = 0;
  for (uint32_t i = 0; i < image->segment_count; i++) {
    uint8_t bytes[8];
    if (!tiff_fragment_read(&view, image->segment_offsets.offset + (uint64_t)i * osize,
          osize, bytes)) {
      return false;
    }
    const uint64_t offset = tiff_uint(bytes, osize, info->little_endian);
    if (offset > latest) {
      latest = offset;
      index = i;
    }
  }
  if (latest / saved->blocksize < CEILDIV(info->metadata_end, saved->blocksize)) {
    return false;
  }
  // Hash in bounded pieces; a distant metadata end must not cause a large
  // speculative allocation.
  EVP_MD_CTX *digest = EVP_MD_CTX_new();
  bool ok = digest && EVP_DigestInit_ex(digest, EVP_sha256(), NULL) == 1;
  uint8_t bytes[4096], hash[32];
  for (uint64_t offset = 0; ok && offset < info->metadata_end;) {
    const uint64_t size = info->metadata_end - offset < sizeof(bytes)
        ? info->metadata_end - offset : sizeof(bytes);
    ok = tiff_fragment_read(&view, offset, size, bytes)
        && EVP_DigestUpdate(digest, bytes, (size_t)size) == 1;
    offset += size;
  }
  unsigned length = 0;
  ok = ok && EVP_DigestFinal_ex(digest, hash, &length) == 1 && length == sizeof(hash);
  EVP_MD_CTX_free(digest);
  if (!ok) {
    return false;
  }
  if (saved->segment_offset != latest || saved->metadata_end != info->metadata_end
      || saved->segment_index != index || memcmp(saved->metadata_digest, hash, sizeof(hash))) {
    tiff_search_reset(saved);
  }
  saved->segment_offset = latest;
  saved->metadata_end = info->metadata_end;
  saved->segment_index = index;
  memcpy(saved->metadata_digest, hash, sizeof(hash));
  return true;
}

// Preflight before any resize/assignment. In particular never pass an out of
// image index into the backend's unchecked reverse apparent-block lookup.
static inline bool tiff_fragment_materialize(CarveInfo *candidate,
                                              TiffFragmentView *view, uint64_t extent) {
  // Publication is bounded by maximum/extent, not a speculative read budget.
  // In particular, budget exhaustion must not occur after map assignment.
  TiffFragmentView publication = *view;
  publication.work = NULL;
  view = &publication;
  if (!tiff_fragment_shape(view, extent) || !tiff_fragment_read(view, 0, extent, NULL)) {
    return false;
  }
  const uint64_t blocks = CEILDIV(extent, view->blocksize);
  const uint64_t image_blocks = CEILDIV(filemirror_filesize(scalpel_state.filemirror),
                                       view->blocksize);
  for (uint64_t i = 0; i < blocks; i++) {
    uint64_t actual;
    if (!tiff_fragment_actual(view, i, &actual) || actual >= image_blocks
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) < 0) {
      return false;
    }
  }
  resize_blockvector(candidate->b, blocks);
  for (uint64_t i = 0; i < blocks; i++) {
    uint64_t actual;
    if (!tiff_fragment_actual(view, i, &actual)) {
      return false;
    }
    blockvector_set_apparent_blocknumber(candidate->b, i,
        filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual));
  }
  inflate_blockvector(candidate->b);
  blockvector_set_data_length(candidate->b, extent);
  for (uint64_t i = 0; i < blocks; i++) {
    uint64_t actual;
    if (!tiff_fragment_actual(view, i, &actual)
        || blockvector_get_actual_blocknumber(candidate->b, i) != (int64_t)actual) {
      return false;
    }
  }
  return tiff_fragment_read(view, 0, extent, NULL);
}

// Preserve only a currently materialized contiguous prefix, stopping at any
// missing slot. Shadow claims do not retroactively erase accepted prefix work.
static inline uint64_t tiff_fragment_prefix(CarveInfo *candidate, uint64_t maximum) {
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t image_size = filemirror_filesize(scalpel_state.filemirror);
  uint64_t length = blockvector_get_data_length(candidate->b);
  if (length > maximum) {
    length = maximum;
  }
  const uint64_t count = blockvector_get_num_blocks(candidate->b);
  if (!blocksize || !count) {
    return 0;
  }
  const int64_t first = blockvector_get_actual_blocknumber(candidate->b, 0);
  if (first < 0) {
    return 0;
  }
  for (uint64_t i = 0; i < CEILDIV(length, blocksize); i++) {
    if (i >= count || i > (uint64_t)INT64_MAX - (uint64_t)first) {
      return i * blocksize;
    }
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    uint64_t available = 0;
    const uint64_t need = length - i * blocksize < blocksize ? length - i * blocksize : blocksize;
    if (actual != first + (int64_t)i || (uint64_t)actual >= CEILDIV(image_size, blocksize)
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual) < 0
        || !filemirror_physical_view(scalpel_state.filemirror,
                                     (uint64_t)actual * blocksize, need, &available)
        || available != need) {
      return i * blocksize;
    }
  }
  return length;
}

// Resource exhaustion may preserve mapped work, never attach a new block or
// publish an unavailable slot. Shadow-only claims do not erase accepted bytes.
static inline void tiff_fragment_keep_mapped(CarveInfo **candidate, uint64_t maximum) {
  BlockVector *b = (*candidate)->b;
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t image_size = filemirror_filesize(scalpel_state.filemirror);
  uint64_t length = blockvector_get_data_length(b);
  if (length > maximum) {
    length = maximum;
  }
  for (uint64_t i = 0; i < CEILDIV(length, blocksize); i++) {
    if (i >= blockvector_get_num_blocks(b)) {
      length = i * blocksize;
      break;
    }
    const int64_t actual = blockvector_get_actual_blocknumber(b, i);
    const int64_t apparent = blockvector_get_apparent_blocknumber(b, i);
    const uint64_t need = length - i * blocksize < blocksize ? length - i * blocksize : blocksize;
    uint64_t available = 0;
    if (actual < 0 || apparent < 0 || (uint64_t)actual >= CEILDIV(image_size, blocksize)
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual) != apparent
        || !filemirror_physical_view(scalpel_state.filemirror,
                                     (uint64_t)actual * blocksize, need, &available)
        || available != need) {
      length = i * blocksize;
      break;
    }
  }
  if (!length) {
    destroy_candidate(candidate);
    return;
  }
  resize_blockvector(b, CEILDIV(length, blocksize));
  blockvector_set_data_length(b, length);
}

static inline bool tiff_search_sane(const TiffSearchState *saved) {
  if (!saved || saved->magic != TIFF_SEARCH_MAGIC || !saved->blocksize
      || saved->blocksize < saved->header_size
      || (saved->header_size != 8 && saved->header_size != 16)
      || saved->maximum < saved->header_size || saved->maximum > SIZE_MAX
      || saved->maximum > INT64_MAX || saved->prefix_length < saved->header_size
      || saved->prefix_length > saved->maximum
      || saved->first_ifd >= saved->maximum || saved->first_ifd % 2
      || !saved->image_size || saved->image_size > INT64_MAX
      || saved->probes > TIFF_SEARCH_MAX_PROBES || saved->trials > TIFF_SEARCH_MAX_TRIALS) {
    return false;
  }
  if (saved->raw_phase > 1) {
    return false;
  }
  if (saved->lookahead.version) {
    const TiffLookaheadProgress *p = &saved->lookahead;
    uint64_t semantics[4];
    if (!saved->raw_phase || !tiff_la_valid(p)
        || saved->raw.phase != TIFF_RAW_EVALUATE
        || saved->raw.eval_index != saved->raw.choice_count || !saved->raw.best_blocks
        || p->binding.image_size != saved->image_size || p->binding.blocksize != saved->blocksize
        || p->binding.length != saved->raw.prefix_length
        || p->binding.maximum != saved->raw.maximum
        || !tiff_la_semantics(&saved->raw, semantics)
        || memcmp(semantics, p->binding.semantics, sizeof(semantics))) {
      return false;
    }
  }
  else {
    const TiffLookaheadProgress zero = {0};
    if (memcmp(&saved->lookahead, &zero, sizeof(zero))) {
      return false;
    }
  }
  if (saved->raw_phase && saved->raw.version) {
    TiffRawIO identity = {.image_size = saved->image_size,
        .maximum = saved->maximum < TIFF_RAW_MAX_BYTES ? saved->maximum : TIFF_RAW_MAX_BYTES,
        .blocksize = saved->blocksize};
    memcpy(identity.image_id, saved->raw.image_id, sizeof(identity.image_id));
    if (!tiff_raw_sane(&saved->raw, &identity) || saved->raw.header != saved->header) {
      return false;
    }
  }
  const uint64_t blocks = CEILDIV(saved->image_size, saved->blocksize);
  const uint64_t logical = tiff_search_anchor_offset(saved) / saved->blocksize;
  if ((saved->segment_offset && (!saved->metadata_end
          || saved->metadata_end > saved->segment_offset
          || saved->segment_offset >= saved->maximum
          || tiff_search_first_split(saved) > logical))
      || (!saved->segment_offset && (saved->metadata_end || saved->segment_index))) {
    return false;
  }
  if ((!logical && (!saved->raw_phase || saved->active_anchor != UINT64_MAX
          || saved->next_anchor || saved->next_split || saved->best_extent
          || saved->probes || saved->trials))
      || saved->header >= blocks || saved->next_anchor > blocks
      || saved->prefix_length > saved->image_size - saved->header * saved->blocksize
      || (saved->active_anchor != UINT64_MAX
          && (saved->active_anchor >= blocks || !saved->next_split
              || saved->next_split > logical + 1
              || saved->next_anchor != saved->active_anchor + 1))) {
    return false;
  }
  if (!saved->best_extent) {
    return !saved->best_split && !saved->best_anchor && saved->best_cost == UINT64_MAX;
  }
  return saved->best_anchor < blocks && saved->best_split >= tiff_search_first_split(saved)
      && saved->best_split <= logical && saved->best_extent <= saved->maximum
      && saved->best_extent > saved->best_split * saved->blocksize
      && saved->best_cost <= UINT64_C(255) * 1024;
}

// Revalidation must not discard an accepted raw prefix merely because its
// distant IFD is not present yet. Retain only identical bytes and physical
// positions; this is saved-work evidence, never complete-file validation.
static inline uint64_t tiff_retained_raw_prefix(CarveInfo *candidate) {
  if (!candidate || !candidate->b || !scalpel_state.blocksize) {
    return 0;
  }
  TiffSearchState *saved = carve_get_state(candidate->carvehashkey);
  if (!tiff_search_sane(saved) || !saved->raw_phase || !saved->raw.version
      || saved->blocksize != scalpel_state.blocksize
      || saved->maximum != scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE
      || saved->image_size != filemirror_filesize(scalpel_state.filemirror)
      || saved->raw.prefix_length > blockvector_get_data_length(candidate->b)) {
    tiff_free_carve_state((void **)&saved);
    return 0;
  }
  const uint64_t length = saved->raw.prefix_length;
  const uint64_t blocks = tiff_raw_blocks(length, saved->blocksize);
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  if (!length || !data || blocks > blockvector_get_num_blocks(candidate->b)) {
    tiff_free_carve_state((void **)&saved);
    return 0;
  }
  uint8_t bytes[32], mapping[32], image[32];
  unsigned int size = 0;
  EVP_MD_CTX *hash = EVP_MD_CTX_new();
  check_memory_allocation(hash, __LINE__, __FILE__, "TIFF retained-prefix hash");
  bool ok = EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1
      && EVP_DigestUpdate(hash, data, (size_t)length) == 1
      && EVP_DigestFinal_ex(hash, bytes, &size) == 1 && size == 32
      && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1;
  bool mapped = true;
  for (uint64_t i = 0; ok && i < blocks; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    if (actual < 0 || (uint64_t)actual >= tiff_raw_blocks(saved->image_size, saved->blocksize)) {
      mapped = false;
      break;
    }
    uint8_t encoded[8];
    for (unsigned j = 0; j < 8; j++) {
      encoded[j] = (uint8_t)((uint64_t)actual >> (8 * j));
    }
    ok = EVP_DigestUpdate(hash, encoded, sizeof(encoded)) == 1;
  }
  ok = ok && EVP_DigestFinal_ex(hash, mapping, &size) == 1 && size == 32
      && tiff_raw_digest(scalpel_state.image_pathname, strlen(scalpel_state.image_pathname), image);
  EVP_MD_CTX_free(hash);
  if (!ok) {
    tiff_free_carve_state((void **)&saved);
    handle_error(SCALPEL_GENERAL_ABORT, "Cannot verify retained TIFF prefix", __LINE__, __FILE__);
  }
  const bool match = mapped && !memcmp(bytes, saved->raw.prefix_digest, sizeof(bytes))
      && !memcmp(mapping, saved->raw.map_digest, sizeof(mapping))
      && !memcmp(image, saved->raw.image_id, sizeof(image));
  tiff_free_carve_state((void **)&saved);
  return match ? length : 0;
}

static inline void tiff_search_reset(TiffSearchState *saved) {
  saved->next_anchor = 0;
  saved->active_anchor = UINT64_MAX;
  saved->next_split = 0;
  saved->best_anchor = 0;
  saved->best_split = 0;
  saved->best_extent = 0;
  saved->best_cost = UINT64_MAX;
  saved->probes = 0;
  saved->trials = 0;
}

// Native bridge for additional raw-raster runs after the two-run search.
// Every raw hypothesis remains PROMISING and never claims coverage.
typedef struct TiffRawNative {
  CarveInfo *candidate;
} TiffRawNative;
static atomic_uint tiff_raw_active = 0;

static inline int tiff_raw_native_stop(void *context);
static inline unsigned tiff_raw_native_status(void *context, uint64_t actual);
static inline bool tiff_raw_native_read(void *context, uint64_t offset, uint64_t size, void *out);
static inline bool tiff_raw_native_eligible(CarveInfo *candidate, const TiffRawCandidate *next);
static inline bool tiff_raw_native_adopt(void *context, const TiffRawCandidate *next);
static inline void tiff_raw_native_reassembly(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc, TiffSearchState *saved);

static inline int tiff_raw_native_stop(void *context) {
  (void)context;
  return atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire);
}

static inline unsigned tiff_raw_native_status(void *context, uint64_t actual) {
  (void)context;
  FileMirror *mirror = scalpel_state.filemirror;
  if (actual >= CEILDIV(filemirror_filesize(mirror), scalpel_state.blocksize)
      || actual > INT64_MAX || filemirror_apparent_blocknumber(mirror, (int64_t)actual) < 0) {
    return 0;
  }
  return TIFF_RAW_VISIBLE | (filemirror_actual_block_covered(mirror, (int64_t)actual)
      ? TIFF_RAW_COVERED : 0);
}

static inline bool tiff_raw_native_read(void *context, uint64_t offset, uint64_t size, void *out) {
  (void)context;
  uint64_t available = 0;
  const char *bytes = filemirror_physical_view(scalpel_state.filemirror, offset, size, &available);
  if (!bytes || available != size) {
    return false;
  }
  if (out) {
    memcpy(out, bytes, (size_t)size);
  }
  return true;
}

// Eligibility is checked against the old materialized owner, never against a
// tentative replacement. A covered block is reusable only at the same slot.
static inline bool tiff_raw_native_eligible(CarveInfo *candidate, const TiffRawCandidate *next) {
  const uint64_t old_count = CEILDIV(blockvector_get_data_length(candidate->b), scalpel_state.blocksize);
  const uint64_t maximum = scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE;
  if (!next->length || next->length > maximum || next->length > TIFF_RAW_MAX_BYTES
      || next->count != CEILDIV(next->length, scalpel_state.blocksize)) {
    return false;
  }
  for (uint64_t i = 0; i < next->count; i++) {
    const unsigned status = tiff_raw_native_status(NULL, next->map[i]);
    if (!(status & TIFF_RAW_VISIBLE) || ((status & TIFF_RAW_COVERED)
        && (i >= old_count || i >= blockvector_get_num_blocks(candidate->b)
            || blockvector_get_actual_blocknumber(candidate->b, i) != (int64_t)next->map[i]))) {
      return false;
    }
  }
  return true;
}

// Prepare and verify a private blockvector before replacing the owner. The
// TIFF-local search commits its prefix/cursor only after this succeeds.
static inline bool tiff_raw_native_adopt(void *context, const TiffRawCandidate *next) {
  TiffRawNative *native = context;
  CarveInfo *candidate = native->candidate;
  if (!tiff_raw_native_eligible(candidate, next)) {
    return false;
  }
  BlockVector *proposal = NULL;
  clone_blockvector(candidate->b, &proposal, true);
  resize_blockvector(proposal, next->count);
  for (uint64_t i = 0; i < next->count; i++) {
    const int64_t apparent = filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)next->map[i]);
    if (apparent < 0) {
      free_blockvector(&proposal);
      return false;
    }
    blockvector_set_apparent_blocknumber(proposal, i, apparent);
  }
  inflate_blockvector(proposal);
  blockvector_set_data_length(proposal, next->length);
  for (uint64_t i = 0; i < next->count; i++) {
    if (blockvector_get_actual_blocknumber(proposal, i) != (int64_t)next->map[i]) {
      free_blockvector(&proposal);
      return false;
    }
  }
  if (!tiff_raw_native_eligible(candidate, next)
      || memcmp(blockvector_get_data_pointer(proposal), next->data, (size_t)next->length)) {
    free_blockvector(&proposal);
    return false;
  }
  free_blockvector(&candidate->b);
  candidate->b = proposal;
  return true;
}

// One bounded extra materialization at a time, independent of worker count.
// Scratch indexes are reconstructed; accepted maps and search cursors are not.
static inline void tiff_raw_native_reassembly(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc, TiffSearchState *saved) {
retry_start:
  for (;;) {
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      return;
    }
    if (tiff_raw_native_stop(NULL)) {
      carve_put_state((*candidate)->carvehashkey, saved);
      if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
        return;
      }
      continue;
    }
    unsigned expected = 0;
    if (atomic_compare_exchange_weak_explicit(&tiff_raw_active, &expected, 1,
          memory_order_acquire, memory_order_relaxed)) {
      break;
    }
    struct timespec delay = {0, 10000000};
    nanosleep(&delay, NULL);
  }
  TiffRawCandidate owner = {0};
  TiffLookaheadRuntime runtime = {0};
  bool yielded = false;
  TiffRawResult result = TIFF_RAW_PARTIAL;
  inflate_blockvector((*candidate)->b);
  owner.length = blockvector_get_data_length((*candidate)->b);
  owner.count = CEILDIV(owner.length, scalpel_state.blocksize);
  if (!owner.length || owner.length > TIFF_RAW_MAX_BYTES
      || owner.length > saved->maximum || owner.count > blockvector_get_num_blocks((*candidate)->b)) {
    goto done;
  }
  owner.data = malloc((size_t)owner.length);
  owner.map = malloc((size_t)owner.count * sizeof(*owner.map));
  if (!owner.data || !owner.map) {
    free(owner.data);
    free(owner.map);
    atomic_store_explicit(&tiff_raw_active, 0, memory_order_release);
    struct timespec delay = {0, 10000000};
    nanosleep(&delay, NULL);
    goto retry_start;
  }
  memcpy(owner.data, blockvector_get_data_pointer((*candidate)->b), (size_t)owner.length);
  for (uint64_t i = 0; i < owner.count; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, i);
    if (actual < 0) {
      goto done;
    }
    owner.map[i] = (uint64_t)actual;
  }
  TiffRawNative native = {*candidate};
  TiffRawIO io = {.read = tiff_raw_native_read, .status = tiff_raw_native_status,
      .stop = tiff_raw_native_stop, .context = &native, .adopt = tiff_raw_native_adopt,
      .image_size = saved->image_size, .maximum = saved->maximum < TIFF_RAW_MAX_BYTES
          ? saved->maximum : TIFF_RAW_MAX_BYTES, .blocksize = saved->blocksize, .candidate = &owner};
  // Backend restore binds the invocation's image. This identifier binds its
  // pathname; current retained bytes and physical maps are rechecked separately.
  if (!tiff_raw_digest(scalpel_state.image_pathname, strlen(scalpel_state.image_pathname), io.image_id)) {
    goto done;
  }
  (*candidate)->flavor = PROMISING;
  (*candidate)->chopped = true;
  if (scalpel_state.write_promising) {
    write_candidate(candidate, true);
  }
  for (;;) {
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      break;
    }
    TiffRawState before = saved->raw;
    TiffLookaheadProgress previous_lookahead = saved->lookahead;
    const uint64_t previous_ticks = runtime.ticks;
    const uint64_t previous_length = owner.length;
    result = tiff_raw_lookahead_search(&io, &saved->raw, &saved->lookahead, &runtime, 200000);
    carve_put_state((*candidate)->carvehashkey, saved);
    if (tiff_raw_native_stop(NULL)) {
      (*candidate)->flavor = PROMISING;
      (*candidate)->chopped = result != TIFF_RAW_COMPLETE_PROMISING;
      if (scalpel_state.write_promising) {
        write_candidate(candidate, true);
      }
      yielded = reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc);
      if (yielded) {
        break;
      }
    }
    if (result == TIFF_RAW_RETRY) {
      struct timespec delay = {0, 10000000};
      nanosleep(&delay, NULL);
      continue;
    }
    if (result == TIFF_RAW_COMPLETE_PROMISING || result == TIFF_RAW_AMBIGUOUS
        || result == TIFF_RAW_STALE
        || !tiff_lookahead_advanced(&before, &previous_lookahead, previous_length,
            previous_ticks, &saved->raw, &saved->lookahead, owner.length, runtime.ticks, result)) {
      break;
    }
  }
done:
  tiff_lookahead_runtime_close(&runtime);
  free(owner.data);
  free(owner.map);
  if (*candidate && !yielded) {
    (*candidate)->flavor = PROMISING;
    (*candidate)->chopped = result != TIFF_RAW_COMPLETE_PROMISING;
    if (scalpel_state.write_promising) {
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
  }
  atomic_store_explicit(&tiff_raw_active, 0, memory_order_release);
}

static inline void tiff_reassembly(ThreadWork *work, CarveInfo **candidate,
                                    uuid_string_t uuidp, uuid_string_t uuidc) {
  if (!candidate || !*candidate || !(*candidate)->b) {
    return;
  }
  const uint32_t blocksize = scalpel_state.blocksize;
  const uint64_t maximum = scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE;
  const uint64_t image_size = filemirror_filesize(scalpel_state.filemirror);
  TiffSearchState *resume = carve_get_state((*candidate)->carvehashkey);
  if (resume && tiff_search_sane(resume) && resume->raw_phase
      && resume->blocksize == blocksize && resume->maximum == maximum
      && resume->image_size == image_size) {
    tiff_raw_native_reassembly(work, candidate, uuidp, uuidc, resume);
    tiff_free_carve_state((void **)&resume);
    return;
  }
  tiff_free_carve_state((void **)&resume);
  inflate_blockvector((*candidate)->b);
  if (blocksize < 16 || !blockvector_get_num_blocks((*candidate)->b)
      || image_size > INT64_MAX || maximum > SIZE_MAX || maximum > INT64_MAX || maximum < 16) {
    destroy_candidate(candidate);
    return;
  }
  const int64_t header = blockvector_get_actual_blocknumber((*candidate)->b, 0);
  uint64_t available = 0;
  const uint8_t *bytes = header < 0 || (uint64_t)header >= CEILDIV(image_size, blocksize)
      ? NULL : (const uint8_t *)filemirror_physical_view(scalpel_state.filemirror,
          (uint64_t)header * blocksize, 16, &available);
  TiffInfo info;
  if (!bytes || tiff_parse(bytes, available, maximum, &info) == TIFF_PARSE_INVALID
      || !info.header_valid) {
    destroy_candidate(candidate);
    return;
  }
  const uint8_t header_size = info.bigtiff ? 16 : 8;
  const uint64_t prefix_length = tiff_fragment_prefix(*candidate, maximum);
  if (prefix_length < header_size) {
    destroy_candidate(candidate);
    return;
  }
  TiffSearchState *saved = carve_get_state((*candidate)->carvehashkey);
  if (!saved) {
    saved = calloc(1, sizeof(*saved));
    check_memory_allocation(saved, __LINE__, __FILE__, "TIFF search progress");
    if (!saved) {
      return;
    }
  }
  if (!tiff_search_sane(saved) || saved->header != (uint64_t)header
      || saved->maximum != maximum || saved->image_size != image_size
      || saved->blocksize != blocksize || saved->first_ifd != info.first_ifd_offset
      || saved->header_size != header_size
      || memcmp(saved->header_bytes, bytes, header_size)) {
    memset(saved, 0, sizeof(*saved));
    saved->magic = TIFF_SEARCH_MAGIC;
    saved->header = (uint64_t)header;
    saved->image_size = image_size;
    saved->maximum = maximum;
    saved->blocksize = blocksize;
    saved->first_ifd = info.first_ifd_offset;
    saved->header_size = header_size;
    saved->prefix_length = prefix_length;
    memcpy(saved->header_bytes, bytes, header_size);
    tiff_search_reset(saved);
  }
  if (saved->prefix_length > prefix_length) {
    saved->prefix_length = prefix_length;
  }
  TiffInfo front_info;
  if (!tiff_front_profile(saved, &front_info) && saved->segment_offset) {
    saved->segment_offset = 0;
    saved->metadata_end = 0;
    saved->segment_index = 0;
    memset(saved->metadata_digest, 0, sizeof(saved->metadata_digest));
    tiff_search_reset(saved);
  }
  TiffFragmentView view = {saved->header, 0, tiff_search_anchor_offset(saved) / blocksize,
                            1, maximum, blocksize, CEILDIV(saved->prefix_length, blocksize), NULL};
  TiffReadWork read_work = {TIFF_READ_MAX_WORK, false};
  view.work = &read_work;
  bool resource_limited = false;
  TiffRasterProfile profile;
  // An old score must never suppress eligible alternatives after its source
  // blocks become covered. Reparse all saved metadata through today's view.
  if (saved->best_extent) {
    view.anchor = saved->best_anchor;
    view.split = saved->best_split;
    if (!tiff_fragment_layout(saved, view.anchor, view.split, &info, &profile, &read_work)
        || info.referenced_extent != saved->best_extent
        || !tiff_fragment_shape(&view, saved->best_extent)
        || !tiff_fragment_read(&view, 0, saved->best_extent, NULL)
        || (!profile.compressed && tiff_fragment_cost(&view, &profile) != saved->best_cost)) {
      if (read_work.limited) {
        resource_limited = true;
      }
      else {
        tiff_search_reset(saved);
      }
    }
  }
  bool yielded = false;
  BlockVector *incoming = NULL;
  clone_blockvector((*candidate)->b, &incoming, true);
  resize_blockvector(incoming, CEILDIV(saved->prefix_length, blocksize));
  blockvector_set_data_length(incoming, saved->prefix_length);
  const uint64_t image_blocks = CEILDIV(image_size, blocksize);
  uint64_t parsed_anchor = UINT64_MAX;
  TiffInfo anchor_info;
  TiffRasterProfile anchor_profile;
  while (view.ifd_block && *candidate && !resource_limited) {
    // Trials remain atomic with respect to checkpoint polling. No pending
    // split/anchor is consumed by a scheduling yield inside the reader.
    view.work = NULL;
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      break;
    }
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      view.anchor = saved->best_anchor;
      view.split = saved->best_extent ? saved->best_split : CEILDIV(saved->prefix_length, blocksize);
      uint64_t keep = saved->best_extent ? saved->best_extent : saved->prefix_length;
      if (!tiff_fragment_materialize(*candidate, &view, keep)) {
        tiff_search_reset(saved);
        parsed_anchor = UINT64_MAX;
        view.split = CEILDIV(saved->prefix_length, blocksize);
        keep = saved->prefix_length;
        if (!tiff_fragment_materialize(*candidate, &view, keep)) {
          destroy_candidate(candidate);
          break;
        }
      }
      (*candidate)->flavor = PROMISING;
      (*candidate)->chopped = true;
      carve_put_state((*candidate)->carvehashkey, saved);
      yielded = reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc);
      if (yielded) {
        break;
      }
    }
    if (saved->trials == TIFF_SEARCH_MAX_TRIALS
        || (saved->active_anchor == UINT64_MAX
            && (saved->next_anchor == image_blocks || saved->probes == TIFF_SEARCH_MAX_PROBES))) {
      break;
    }
    if (saved->active_anchor == UINT64_MAX) {
      const uint64_t anchor = saved->next_anchor++;
      if (!tiff_fragment_probe(saved, anchor)) {
        continue;
      }
      if (!saved->segment_offset) {
        saved->probes++;
      }
      saved->active_anchor = anchor;
      saved->next_split = view.ifd_block > anchor ? view.ifd_block - anchor : 1;
      if (saved->next_split < tiff_search_first_split(saved)) {
        saved->next_split = tiff_search_first_split(saved);
      }
    }
    view.anchor = saved->active_anchor;
    read_work = (TiffReadWork){TIFF_READ_MAX_WORK, false};
    view.work = &read_work;
    // Metadata discovery uses the earliest physically possible seam; an
    // accepted split is reparsed independently below before it is retained.
    view.split = view.ifd_block > view.anchor ? view.ifd_block - view.anchor : 1;
    if (view.split < tiff_search_first_split(saved)) {
      view.split = tiff_search_first_split(saved);
    }
    if (parsed_anchor != view.anchor) {
      if (saved->segment_offset) {
        TiffInfo probe = front_info;
        const TiffDecodeLimits limits = tiff_decode_limits();
        const TiffParseResult decoded = view.split > view.ifd_block
            ? TIFF_PARSE_DAMAGED : tiff_decode_selection(tiff_fragment_read, &view,
                &probe, &limits, 0, saved->segment_index);
        if (decoded != TIFF_PARSE_COMPLETE) {
          if (read_work.limited || decoded == TIFF_PARSE_LIMIT) {
            resource_limited = true;
            break;
          }
          saved->active_anchor = UINT64_MAX;
          continue;
        }
        if (saved->next_split == view.split) {
          saved->probes++;
        }
      }
      if (!tiff_fragment_layout(saved, view.anchor, view.split, &anchor_info, &anchor_profile, &read_work)
          || (!anchor_profile.compressed && (anchor_profile.stride > maximum / 2
          || anchor_profile.start > maximum - 2 * anchor_profile.stride))) {
        if (read_work.limited) {
          resource_limited = true;
          break;
        }
        saved->active_anchor = UINT64_MAX;
        continue;
      }
      parsed_anchor = view.anchor;
    }
    const uint64_t first_split = anchor_profile.compressed ? tiff_search_first_split(saved)
        : CEILDIV(anchor_profile.start + 2 * anchor_profile.stride, blocksize);
    if (saved->next_split < first_split) {
      saved->next_split = first_split;
    }
    if (saved->next_split > view.ifd_block || saved->next_split > (anchor_profile.end - 1) / blocksize) {
      saved->active_anchor = UINT64_MAX;
      continue;
    }
    view.split = saved->next_split++;
    saved->trials++;
    if (!tiff_fragment_shape(&view, anchor_info.referenced_extent)) {
      continue;
    }
    uint64_t cost = anchor_profile.compressed ? 0 : tiff_fragment_cost(&view, &anchor_profile);
    if (cost >= saved->best_cost
        || !tiff_fragment_layout(saved, view.anchor, view.split, &info, &profile, &read_work)
        || !tiff_fragment_shape(&view, info.referenced_extent)
        || !tiff_fragment_read(&view, 0, info.referenced_extent, NULL)) {
      if (read_work.limited) {
        resource_limited = true;
        break;
      }
      continue;
    }
    if (profile.compressed) {
      TiffDecodeLimits limits = tiff_decode_limits();
      if (saved->segment_offset) {
        // A join between independent streams has no codec evidence linking
        // the runs. Require a stream crossing this seam, and test it first.
        const TiffImageInfo *image = &info.images[0];
        const uint8_t osize = tiff_type_size(image->segment_offsets.type, info.bigtiff);
        const uint8_t csize = tiff_type_size(image->segment_counts.type, info.bigtiff);
        uint32_t crossing = UINT32_MAX;
        uint64_t crossing_offset = 0, crossing_size = 0;
        const uint64_t seam = view.split * blocksize;
        for (uint32_t i = 0; i < image->segment_count; i++) {
          uint8_t offset_bytes[8], count_bytes[8];
          if (!tiff_fragment_read(&view, image->segment_offsets.offset + (uint64_t)i * osize,
                osize, offset_bytes)
              || !tiff_fragment_read(&view, image->segment_counts.offset + (uint64_t)i * csize,
                csize, count_bytes)) {
            break;
          }
          const uint64_t offset = tiff_uint(offset_bytes, osize, info.little_endian);
          const uint64_t count = tiff_uint(count_bytes, csize, info.little_endian);
          if (offset < seam && seam - offset < count) {
            crossing = i;
            crossing_offset = offset;
            crossing_size = count;
            break;
          }
        }
        TiffInfo probe = info;
        TiffParseResult decoded = crossing == UINT32_MAX ? TIFF_PARSE_DAMAGED
            : tiff_deflate_integrity(tiff_fragment_read, &view, crossing_offset,
                crossing_size, limits.segment_bytes);
        if (decoded == TIFF_PARSE_COMPLETE) {
          decoded = tiff_decode_selection(tiff_fragment_read, &view, &probe, &limits, 0, crossing);
        }
        if (decoded != TIFF_PARSE_COMPLETE) {
          if (read_work.limited || decoded == TIFF_PARSE_LIMIT) {
            // This trial was not completed; a later invocation must retry it.
            saved->next_split--;
            saved->trials--;
            resource_limited = true;
            break;
          }
          continue;
        }
      }
      if (tiff_fragment_decode(&view, &info, &limits) != TIFF_PARSE_COMPLETE
          || !info.payload_decoded) {
        if (read_work.limited) {
          resource_limited = true;
          break;
        }
        continue;
      }
      cost = 0;
    }
    else {
      cost = tiff_fragment_cost(&view, &profile);
    }
    if (read_work.limited) {
      resource_limited = true;
      break;
    }
    if (cost < saved->best_cost) {
      saved->best_anchor = view.anchor;
      saved->best_split = view.split;
      saved->best_extent = info.referenced_extent;
      saved->best_cost = cost;
    }
  }
  if (*candidate && !yielded) {
    // Exhaustion is not a proof of a complete file, nor a reason to discard
    // the already materialized checkpoint prefix. Do not remap on this path.
    view.work = NULL;
    bool complete = false;
    view.anchor = saved->best_anchor;
    view.split = saved->best_split;
    if (!resource_limited && saved->best_extent
        && tiff_fragment_materialize(*candidate, &view, saved->best_extent)) {
      complete = tiff_validate((const uint8_t *)blockvector_get_data_pointer((*candidate)->b),
          saved->best_extent, maximum, &info, NULL) == TIFF_PARSE_COMPLETE
          && info.payload_decoded && info.referenced_extent == saved->best_extent
          && tiff_fragment_read(&view, 0, saved->best_extent, NULL);
    }
    if (!complete && !resource_limited) {
      view.split = CEILDIV(saved->prefix_length, blocksize);
      if (!tiff_fragment_materialize(*candidate, &view, saved->prefix_length)) {
        destroy_candidate(candidate);
      }
    }
    if (resource_limited) {
      tiff_fragment_keep_mapped(candidate, maximum);
    }
    if (*candidate && complete && !info.has_uncompressed_payload) {
      bool validates = true, promising = false;
      uint64_t validates_to = saved->best_extent - 1;
      tiff_candidate_validate(*candidate, &validates, &validates_to, &promising);
      // Use the ordinary candidate gate after full decoding, then recheck
      // physical eligibility before the existing writer publishes and covers.
      if (validates && validates_to + 1 == saved->best_extent
          && tiff_fragment_read(&view, 0, saved->best_extent, NULL)) {
        (*candidate)->flavor = VALIDATED;
        (*candidate)->chopped = false;
        write_candidate(candidate, false);
      }
    }
    if (*candidate) {
      (*candidate)->chopped = !complete;
      (*candidate)->flavor = PROMISING;
      if (scalpel_state.write_promising) {
        write_candidate(candidate, true);
      }
      // Keep the two-run hypothesis separately. Raw multi-run search starts
      // from the original retained prefix, never from a speculative full map.
      if (!resource_limited && (!complete || info.has_uncompressed_payload)
          && blocksize >= 64 && blocksize <= 65536
          && saved->prefix_length <= TIFF_RAW_MAX_BYTES) {
        free_blockvector(&(*candidate)->b);
        (*candidate)->b = incoming;
        incoming = NULL;
        saved->raw_phase = 1;
        memset(&saved->raw, 0, sizeof(saved->raw));
        carve_put_state((*candidate)->carvehashkey, saved);
        tiff_raw_native_reassembly(work, candidate, uuidp, uuidc, saved);
      }
      else if (scalpel_state.write_promising) {
        write_candidate(candidate, false);
      }
      else {
        destroy_candidate(candidate);
      }
    }
  }
  if (incoming) {
    free_blockvector(&incoming);
  }
  tiff_free_carve_state((void **)&saved);
}

// Backend checkpoints are native-machine records, like the enclosing state.
// Validate resource/cursor bounds before allowing a saved record into memory.
static inline bool tiff_serialize_carve_state(void **state, FILE *fp, StateSerialization mode) {
  if (!state || !fp) {
    return false;
  }
  if (mode == SERIALIZE) {
    const TiffSearchState *saved = *state;
    if (!tiff_search_sane(saved)) {
      return false;
    }
    const uint64_t present = saved->lookahead.version != 0;
    uint8_t wire[16 + sizeof(TiffLookaheadProgress) + 32];
    return fwrite(saved, offsetof(TiffSearchState, lookahead), 1, fp) == 1
        && fwrite(&present, sizeof(present), 1, fp) == 1
        && (!present || (tiff_la_store(&saved->lookahead, wire, sizeof(wire))
            && fwrite(wire, sizeof(wire), 1, fp) == 1));
  }
  if (mode != DESERIALIZE) {
    return false;
  }
  TiffSearchState saved = {0};
  uint64_t present;
  uint8_t wire[16 + sizeof(TiffLookaheadProgress) + 32];
  if (fread(&saved, offsetof(TiffSearchState, lookahead), 1, fp) != 1
      || saved.magic != TIFF_SEARCH_MAGIC || fread(&present, sizeof(present), 1, fp) != 1
      || present > 1 || (present && (fread(wire, sizeof(wire), 1, fp) != 1
          || !tiff_la_load(&saved.lookahead, wire, sizeof(wire)))) || !tiff_search_sane(&saved)) {
    return false;
  }
  *state = tiff_clone_carve_state(&saved);
  return true;
}

static inline void *tiff_clone_carve_state(const void *state) {
  if (!state) {
    return NULL;
  }
  TiffSearchState *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "TIFF progress clone");
  memcpy(copy, state, sizeof(*copy));
  return copy;
}

static inline void tiff_free_carve_state(void **state) {
  if (state) {
    free(*state);
    *state = NULL;
  }
}

static inline size_t tiff_sizeof_carve_state(const void *state) {
  return state ? sizeof(TiffSearchState) : 0;
}

#endif
#endif
