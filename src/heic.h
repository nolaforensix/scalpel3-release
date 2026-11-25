// SPDX-License-Identifier: GPL-3.0-only
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors. See LICENSE.md and README.md for licensing information.

#ifndef SCALPEL_HEIC_H
#define SCALPEL_HEIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Bounded still-image profile, not universal ISO format limits. No heap state.
// Sources: nokiatech.github.io/heif/technical.html and libheif 1.20.2 box.cc,
// codecs/hevc_boxes.cc, image-items/grid.cc (implementation cross-checks).
// COMPLETE means STRUCTURAL ONLY, never full payload validation. In particular,
// libheif 1.20.2-1ubuntu0.6's libde265 v1 plugin conceals decoder errors.
#define HEIC_MAX_ITEMS 256U
#define HEIC_MAX_EXTENTS 1024U
#define HEIC_MAX_PROPERTIES 256U
#define HEIC_MAX_ASSOCIATIONS 32U
#define HEIC_MAX_EDGES 1024U
#define HEIC_MAX_BOXES 4096U
#define HEIC_MAX_STORES 64U
#define HEIC_MAX_NALS 65536U
#define HEIC_MAX_DEPTH 16U
#define HEIC_MAX_STRING 1024U
#define HEIC_MAX_ITEM_BYTES (32ULL * 1024 * 1024)
#define HEIC_MAX_TOTAL_BYTES (128ULL * 1024 * 1024)
#define HEIC_MAX_IMAGE_PIXELS (32ULL * 1024 * 1024)
#define HEIC_MAX_TOTAL_PIXELS (128ULL * 1024 * 1024)
#define HEIC_MAX_METADATA_BYTES (8ULL * 1024 * 1024)
#define HEIC_FOURCC(a,b,c,d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | \
                            ((uint32_t)(c) << 8) | (uint32_t)(d))
#define HEIC_TRY(expr) do { HeicParseResult hr_ = (expr); \
  if (hr_ != HEIC_PARSE_COMPLETE) { return hr_; } } while (0)

typedef enum HeicParseResult {
  HEIC_PARSE_INVALID,
  HEIC_PARSE_PARTIAL,
  HEIC_PARSE_DAMAGED,
  HEIC_PARSE_UNSUPPORTED,
  HEIC_PARSE_LIMIT,
  HEIC_PARSE_COMPLETE,
  HEIC_PARSE_INTERRUPTED
} HeicParseResult;

typedef struct HeicExtent {
  uint64_t offset;
  uint64_t length;
} HeicExtent;

typedef struct HeicItem {
  uint32_t id, type, width, height;
  uint16_t first_extent, extent_count, hvcc_property;
  uint16_t associations[HEIC_MAX_ASSOCIATIONS];
  uint8_t association_count, method, nal_length_size;
  uint64_t bytes;
  bool hidden, image, located, associated;
} HeicItem;

typedef struct HeicProperty {
  uint32_t type;
  uint64_t offset, length;
} HeicProperty;

typedef struct HeicEdge {
  uint32_t type, from_id, to_id;
  uint16_t from, to;
} HeicEdge;

typedef struct HeicInfo {
  uint64_t required_extent, referenced_extent, file_extent;
  uint64_t required_input;
  uint64_t total_item_bytes, total_image_pixels, metadata_bytes, metadata_end;
  uint32_t primary_id, item_count, extent_count, property_count, edge_count;
  uint32_t image_count, coded_image_count, hidden_image_count, nal_count;
  uint32_t auxiliary_count, thumbnail_count, grid_count, box_count;
  bool header_valid, metadata_complete, structural_complete, payload_decoded, extent_is_minimum;
  HeicItem items[HEIC_MAX_ITEMS];
  HeicExtent extents[HEIC_MAX_EXTENTS];
  HeicProperty properties[HEIC_MAX_PROPERTIES];
  HeicEdge edges[HEIC_MAX_EDGES];
} HeicInfo;

typedef struct HeicCursor {
  const uint8_t *data;
  uint64_t pos, end;
  bool bad;
} HeicCursor;

typedef struct HeicBox {
  uint64_t payload, end;
  uint32_t type;
} HeicBox;

typedef struct HeicParser {
  const uint8_t *data;
  uint64_t length, maximum;
  HeicInfo *info;
  HeicExtent stores[HEIC_MAX_STORES];
  uint32_t store_count;
  HeicExtent idat;
} HeicParser;

static inline uint64_t heic_uint(HeicCursor *c, uint8_t size);
static inline HeicParseResult heic_string(HeicCursor *c);
static inline HeicParseResult heic_box(HeicParser *p, uint64_t start,
                                      uint64_t parent_end, HeicBox *b);
static inline HeicCursor heic_cursor(const HeicParser *p, const HeicBox *b);
static inline int32_t heic_item_index(const HeicInfo *info, uint32_t id);
static inline HeicParseResult heic_iinf(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_iloc(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_iprp(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_iref(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_meta(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_dinf(HeicParser *p, const HeicBox *box);
static inline HeicParseResult heic_nal_header(const uint8_t *data, uint64_t n,
                                             int32_t expected_type);
static inline HeicParseResult heic_hvcc(HeicParser *p, HeicItem *item,
                                       const HeicProperty *prop);
static inline HeicParseResult heic_properties(HeicParser *p, HeicItem *item);
static inline bool heic_item_read(const HeicParser *p, const HeicItem *item,
                                  uint64_t pos, uint8_t *out, uint8_t n);
static inline HeicParseResult heic_payloads(HeicParser *p, bool check_payload);
static inline HeicParseResult heic_graph(HeicParser *p);
static inline HeicParseResult heic_parse(const uint8_t *data, uint64_t length,
                                        uint64_t maximum_size, HeicInfo *info);
static inline HeicParseResult heic_parse_metadata(const uint8_t *data, uint64_t length,
                                                 uint64_t maximum_size, HeicInfo *info);
static inline HeicParseResult heic_parse_mode(const uint8_t *data, uint64_t length,
    uint64_t maximum_size, HeicInfo *info, bool metadata_only);

// Cursor operations cannot advance beyond their enclosing, present box.
static inline uint64_t heic_uint(HeicCursor *c, uint8_t size) {
  if (c->bad || size > 8 || size > c->end - c->pos) {
    c->bad = true;
    return 0;
  }
  uint64_t value = 0;
  for (uint8_t i = 0; i < size; i++) {
    value = (value << 8) | c->data[c->pos++];
  }
  return value;
}

static inline HeicParseResult heic_string(HeicCursor *c) {
  for (uint32_t i = 0; i < HEIC_MAX_STRING; i++) {
    if (c->bad || c->pos == c->end) {
      return HEIC_PARSE_DAMAGED;
    }
    if (heic_uint(c, 1) == 0) {
      return HEIC_PARSE_COMPLETE;
    }
  }
  return HEIC_PARSE_LIMIT;
}

// Size-zero boxes are unsafe in a disk-backed carver window: its EOF is not
// the file's EOF. Extended sizes are checked before any pointer arithmetic.
static inline HeicParseResult heic_box(HeicParser *p, uint64_t start,
                                      uint64_t parent_end, HeicBox *b) {
  if (++p->info->box_count > HEIC_MAX_BOXES) {
    return HEIC_PARSE_LIMIT;
  }
  if (start > parent_end || parent_end - start < 8) {
    return HEIC_PARSE_DAMAGED;
  }
  if (start > p->length || p->length - start < 8) {
    p->info->required_input = start + 8;
    if (start + 8 > p->info->required_extent) {
      p->info->required_extent = start + 8;
    }
    if (start + 8 > p->maximum) {
      return HEIC_PARSE_LIMIT;
    }
    return HEIC_PARSE_PARTIAL;
  }
  HeicCursor c = {p->data, start, p->length, false};
  uint64_t size = heic_uint(&c, 4);
  b->type = (uint32_t)heic_uint(&c, 4);
  if (size == 0) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  if (size == 1) {
    if (parent_end - start < 16) {
      return HEIC_PARSE_DAMAGED;
    }
    if (p->length - start < 16) {
      p->info->required_input = start + 16;
      if (start + 16 > p->info->required_extent) {
        p->info->required_extent = start + 16;
      }
      if (start + 16 > p->maximum) {
        return HEIC_PARSE_LIMIT;
      }
      return HEIC_PARSE_PARTIAL;
    }
    size = heic_uint(&c, 8);
  }
  if (size < c.pos - start || size > UINT64_MAX - start) {
    return HEIC_PARSE_DAMAGED;
  }
  b->payload = c.pos;
  b->end = start + size;
  if (b->end > parent_end) {
    return HEIC_PARSE_DAMAGED;
  }
  if (b->end > p->info->required_extent) {
    p->info->required_extent = b->end;
  }
  if (b->end > p->maximum) {
    return HEIC_PARSE_LIMIT;
  }
  if (b->end > p->length) {
    p->info->required_input = b->end;
    return HEIC_PARSE_PARTIAL;
  }
  return HEIC_PARSE_COMPLETE;
}

static inline HeicCursor heic_cursor(const HeicParser *p, const HeicBox *b) {
  HeicCursor c = {p->data, b->payload, b->end, false};
  return c;
}

static inline int32_t heic_item_index(const HeicInfo *info, uint32_t id) {
  for (uint32_t i = 0; i < info->item_count; i++) {
    if (info->items[i].id == id) {
      return (int32_t)i;
    }
  }
  return -1;
}

// Parse item declarations first; later boxes may appear in any sibling order.
static inline HeicParseResult heic_iinf(HeicParser *p, const HeicBox *box) {
  HeicCursor c = heic_cursor(p, box);
  uint32_t full = (uint32_t)heic_uint(&c, 4);
  if ((full & 0xffffff) || (full >> 24) > 1) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  uint32_t count = (uint32_t)heic_uint(&c, (full >> 24) ? 4 : 2);
  if (!count || c.bad) {
    return HEIC_PARSE_DAMAGED;
  }
  if (count > HEIC_MAX_ITEMS) {
    return HEIC_PARSE_LIMIT;
  }
  for (uint32_t i = 0; i < count; i++) {
    HeicBox b;
    HEIC_TRY(heic_box(p, c.pos, c.end, &b));
    if (b.type != HEIC_FOURCC('i','n','f','e')) {
      return HEIC_PARSE_DAMAGED;
    }
    HeicCursor f = heic_cursor(p, &b);
    full = (uint32_t)heic_uint(&f, 4);
    uint8_t version = (uint8_t)(full >> 24);
    if ((version != 2 && version != 3) || (full & 0xfffffe)) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    uint32_t id = (uint32_t)heic_uint(&f, version == 2 ? 2 : 4);
    if (!id || heic_item_index(p->info, id) >= 0) {
      return HEIC_PARSE_DAMAGED;
    }
    if (heic_uint(&f, 2)) {
      return HEIC_PARSE_UNSUPPORTED; // Protected item.
    }
    HeicItem *item = &p->info->items[p->info->item_count++];
    item->id = id;
    item->type = (uint32_t)heic_uint(&f, 4);
    item->hidden = (full & 1) != 0;
    item->image = item->type == HEIC_FOURCC('h','v','c','1') ||
                  item->type == HEIC_FOURCC('g','r','i','d');
    HEIC_TRY(heic_string(&f));
    if (item->type == HEIC_FOURCC('m','i','m','e')) {
      HEIC_TRY(heic_string(&f));
      if (f.pos != f.end) {
        HEIC_TRY(heic_string(&f));
      }
    } else if (!item->image && item->type != HEIC_FOURCC('E','x','i','f')) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    if (f.bad || f.pos != f.end) {
      return HEIC_PARSE_DAMAGED;
    }
    c.pos = b.end;
  }
  return c.pos == c.end ? HEIC_PARSE_COMPLETE : HEIC_PARSE_DAMAGED;
}

// Resolve only local iloc methods 0 (mdat) and 1 (idat), never external URLs.
static inline HeicParseResult heic_iloc(HeicParser *p, const HeicBox *box) {
  HeicCursor c = heic_cursor(p, box);
  uint32_t full = (uint32_t)heic_uint(&c, 4);
  uint8_t version = (uint8_t)(full >> 24);
  if ((full & 0xffffff) || version > 2) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  uint8_t sizes = (uint8_t)heic_uint(&c, 1);
  uint8_t os = sizes >> 4, ls = sizes & 15;
  sizes = (uint8_t)heic_uint(&c, 1);
  uint8_t bs = sizes >> 4, is = sizes & 15;
  if ((os != 0 && os != 4 && os != 8) || (ls != 4 && ls != 8) ||
      (bs != 0 && bs != 4 && bs != 8) || (is != 0 && is != 4 && is != 8) ||
      (version == 0 && is)) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  uint32_t count = (uint32_t)heic_uint(&c, version < 2 ? 2 : 4);
  if (count != p->info->item_count) {
    return HEIC_PARSE_DAMAGED;
  }
  for (uint32_t i = 0; i < count; i++) {
    int32_t index = heic_item_index(p->info,
        (uint32_t)heic_uint(&c, version < 2 ? 2 : 4));
    if (index < 0 || p->info->items[index].located) {
      return HEIC_PARSE_DAMAGED;
    }
    HeicItem *item = &p->info->items[index];
    uint16_t method = version ? (uint16_t)heic_uint(&c, 2) : 0;
    if (method > 1 || heic_uint(&c, 2)) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    item->method = (uint8_t)method;
    uint64_t base = heic_uint(&c, bs);
    uint32_t extents = (uint32_t)heic_uint(&c, 2);
    if (c.bad || !extents) {
      return HEIC_PARSE_DAMAGED;
    }
    if (extents > HEIC_MAX_EXTENTS - p->info->extent_count) {
      return HEIC_PARSE_LIMIT;
    }
    item->located = true;
    item->first_extent = (uint16_t)p->info->extent_count;
    item->extent_count = (uint16_t)extents;
    for (uint32_t j = 0; j < extents; j++) {
      if (version && heic_uint(&c, is)) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      uint64_t offset = heic_uint(&c, os), length = heic_uint(&c, ls);
      if (c.bad || !length || offset > UINT64_MAX - base) {
        return HEIC_PARSE_DAMAGED;
      }
      offset += base;
      if (method == 1) {
        if (!p->idat.length || offset > p->idat.length ||
            length > p->idat.length - offset) {
          return HEIC_PARSE_DAMAGED;
        }
        offset += p->idat.offset;
      }
      if (length > UINT64_MAX - offset) {
        return HEIC_PARSE_DAMAGED;
      }
      if (offset + length > p->maximum || length > HEIC_MAX_ITEM_BYTES - item->bytes) {
        return HEIC_PARSE_LIMIT;
      }
      HeicExtent *ex = &p->info->extents[p->info->extent_count++];
      ex->offset = offset;
      ex->length = length;
      item->bytes += length;
      if (offset + length > p->info->required_extent) {
        p->info->required_extent = offset + length;
      }
    }
    if (item->bytes > HEIC_MAX_TOTAL_BYTES - p->info->total_item_bytes) {
      return HEIC_PARSE_LIMIT;
    }
    p->info->total_item_bytes += item->bytes;
  }
  return !c.bad && c.pos == c.end ? HEIC_PARSE_COMPLETE : HEIC_PARSE_DAMAGED;
}

static inline HeicParseResult heic_iprp(HeicParser *p, const HeicBox *box) {
  HeicBox ipco = {0}, ipma = {0};
  for (uint64_t pos = box->payload; pos < box->end;) {
    HeicBox b;
    HEIC_TRY(heic_box(p, pos, box->end, &b));
    if (b.type == HEIC_FOURCC('i','p','c','o') && !ipco.end) {
      ipco = b;
    } else if (b.type == HEIC_FOURCC('i','p','m','a') && !ipma.end) {
      ipma = b;
    } else {
      return HEIC_PARSE_UNSUPPORTED;
    }
    pos = b.end;
  }
  if (!ipco.end || !ipma.end) {
    return HEIC_PARSE_DAMAGED;
  }
  for (uint64_t pos = ipco.payload; pos < ipco.end;) {
    HeicBox b;
    HEIC_TRY(heic_box(p, pos, ipco.end, &b));
    if (p->info->property_count == HEIC_MAX_PROPERTIES) {
      return HEIC_PARSE_LIMIT;
    }
    HeicProperty *pr = &p->info->properties[p->info->property_count++];
    pr->type = b.type;
    pr->offset = b.payload;
    pr->length = b.end - b.payload;
    pos = b.end;
  }
  HeicCursor c = heic_cursor(p, &ipma);
  uint32_t full = (uint32_t)heic_uint(&c, 4);
  if ((full & 0xfffffe) || (full >> 24) > 1) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  bool wide = (full & 1) != 0;
  uint32_t count = (uint32_t)heic_uint(&c, 4);
  if (count > p->info->item_count) {
    return HEIC_PARSE_DAMAGED;
  }
  for (uint32_t i = 0; i < count; i++) {
    int32_t index = heic_item_index(p->info,
        (uint32_t)heic_uint(&c, (full >> 24) ? 4 : 2));
    if (index < 0 || p->info->items[index].associated) {
      return HEIC_PARSE_DAMAGED;
    }
    HeicItem *item = &p->info->items[index];
    item->associated = true;
    uint32_t n = (uint32_t)heic_uint(&c, 1);
    if (n > HEIC_MAX_ASSOCIATIONS) {
      return HEIC_PARSE_LIMIT;
    }
    for (uint32_t j = 0; j < n; j++) {
      uint16_t a = (uint16_t)heic_uint(&c, wide ? 2 : 1);
      if (!wide) {
        a = (uint16_t)((a & 127) | ((a & 128) << 8));
      }
      uint16_t prop = a & 32767;
      if (c.bad || prop > p->info->property_count || (!prop && (a & 32768))) {
        return HEIC_PARSE_DAMAGED;
      }
      if (prop) {
        for (uint32_t k = 0; k < item->association_count; k++) {
          if ((item->associations[k] & 32767) == prop) {
            return HEIC_PARSE_DAMAGED;
          }
        }
        item->associations[item->association_count++] = a;
      }
    }
  }
  return !c.bad && c.pos == c.end ? HEIC_PARSE_COMPLETE : HEIC_PARSE_DAMAGED;
}

static inline HeicParseResult heic_iref(HeicParser *p, const HeicBox *box) {
  HeicCursor c = heic_cursor(p, box);
  uint32_t full = (uint32_t)heic_uint(&c, 4);
  if ((full & 0xffffff) || (full >> 24) > 1) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  uint8_t ids = (full >> 24) ? 4 : 2;
  while (!c.bad && c.pos < c.end) {
    HeicBox b;
    HEIC_TRY(heic_box(p, c.pos, c.end, &b));
    if (b.type != HEIC_FOURCC('d','i','m','g') &&
        b.type != HEIC_FOURCC('a','u','x','l') &&
        b.type != HEIC_FOURCC('t','h','m','b') &&
        b.type != HEIC_FOURCC('c','d','s','c')) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    HeicCursor r = heic_cursor(p, &b);
    uint32_t from = (uint32_t)heic_uint(&r, ids);
    for (uint32_t j = 0; j < p->info->edge_count; j++) {
      if (p->info->edges[j].from_id == from && p->info->edges[j].type == b.type) {
        return HEIC_PARSE_DAMAGED;
      }
    }
    uint32_t count = (uint32_t)heic_uint(&r, 2);
    if (!count) {
      return HEIC_PARSE_DAMAGED;
    }
    if (count > HEIC_MAX_EDGES - p->info->edge_count) {
      return HEIC_PARSE_LIMIT;
    }
    for (uint32_t i = 0; i < count; i++) {
      HeicEdge *edge = &p->info->edges[p->info->edge_count++];
      edge->type = b.type;
      edge->from_id = from;
      edge->to_id = (uint32_t)heic_uint(&r, ids);
    }
    if (r.bad || r.pos != r.end) {
      return HEIC_PARSE_DAMAGED;
    }
    c.pos = b.end;
  }
  return c.bad ? HEIC_PARSE_DAMAGED : HEIC_PARSE_COMPLETE;
}

// A declared self-contained data reference is harmless. Other references are
// unsupported even when unused; no resolver or file-opening code is involved.
static inline HeicParseResult heic_dinf(HeicParser *p, const HeicBox *box) {
  HeicBox dref;
  HEIC_TRY(heic_box(p, box->payload, box->end, &dref));
  if (dref.type != HEIC_FOURCC('d','r','e','f') || dref.end != box->end) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  HeicCursor c = heic_cursor(p, &dref);
  uint64_t full = heic_uint(&c, 4), count = heic_uint(&c, 4);
  if (full || count != 1 || c.bad) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  HeicBox url;
  HEIC_TRY(heic_box(p, c.pos, c.end, &url));
  c = heic_cursor(p, &url);
  if (url.type != HEIC_FOURCC('u','r','l',' ') || url.end != dref.end ||
      heic_uint(&c, 4) != 1 || c.bad || c.pos != c.end) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  return HEIC_PARSE_COMPLETE;
}

static inline HeicParseResult heic_meta(HeicParser *p, const HeicBox *box) {
  HeicCursor c = heic_cursor(p, box);
  if (heic_uint(&c, 4) || c.bad) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  HeicBox iinf = {0}, iloc = {0}, iprp = {0}, iref = {0};
  bool pitm = false, hdlr = false, dinf = false;
  while (c.pos < c.end) {
    HeicBox b;
    HEIC_TRY(heic_box(p, c.pos, c.end, &b));
    HeicBox *target = NULL;
    if (b.type == HEIC_FOURCC('i','i','n','f')) {
      target = &iinf;
    } else if (b.type == HEIC_FOURCC('i','l','o','c')) {
      target = &iloc;
    } else if (b.type == HEIC_FOURCC('i','p','r','p')) {
      target = &iprp;
    } else if (b.type == HEIC_FOURCC('i','r','e','f')) {
      target = &iref;
    } else if (b.type == HEIC_FOURCC('i','d','a','t')) {
      if (p->idat.length || b.end == b.payload) {
        return HEIC_PARSE_DAMAGED;
      }
      p->idat.offset = b.payload;
      p->idat.length = b.end - b.payload;
    } else if (b.type == HEIC_FOURCC('d','i','n','f')) {
      if (dinf) {
        return HEIC_PARSE_DAMAGED;
      }
      HEIC_TRY(heic_dinf(p, &b));
      dinf = true;
    } else if (b.type == HEIC_FOURCC('p','i','t','m')) {
      HeicCursor r = heic_cursor(p, &b);
      uint32_t full = (uint32_t)heic_uint(&r, 4);
      if (pitm || (full & 0xffffff) || (full >> 24) > 1) {
        return HEIC_PARSE_DAMAGED;
      }
      p->info->primary_id = (uint32_t)heic_uint(&r, full ? 4 : 2);
      if (r.bad || r.pos != r.end) {
        return HEIC_PARSE_DAMAGED;
      }
      pitm = true;
    } else if (b.type == HEIC_FOURCC('h','d','l','r')) {
      HeicCursor r = heic_cursor(p, &b);
      uint64_t full = heic_uint(&r, 4), predefined = heic_uint(&r, 4);
      uint64_t handler = heic_uint(&r, 4);
      if (hdlr || full || predefined || handler != HEIC_FOURCC('p','i','c','t')) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      for (uint32_t i = 0; i < 3; i++) {
        if (heic_uint(&r, 4)) {
          return HEIC_PARSE_DAMAGED;
        }
      }
      if (r.bad) {
        return HEIC_PARSE_DAMAGED;
      }
      HEIC_TRY(heic_string(&r));
      if (r.end - r.pos > HEIC_MAX_STRING) {
        return HEIC_PARSE_LIMIT;
      }
      while (r.pos < r.end) {
        if (heic_uint(&r, 1)) {
          return HEIC_PARSE_DAMAGED;
        }
      }
      hdlr = true;
    } else if (b.type != HEIC_FOURCC('f','r','e','e')) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    if (target) {
      if (target->end) {
        return HEIC_PARSE_DAMAGED;
      }
      *target = b;
    }
    c.pos = b.end;
  }
  if (!pitm || !hdlr || !iinf.end || !iloc.end || !iprp.end) {
    return HEIC_PARSE_DAMAGED;
  }
  HEIC_TRY(heic_iinf(p, &iinf));
  HEIC_TRY(heic_iloc(p, &iloc));
  HEIC_TRY(heic_iprp(p, &iprp));
  if (iref.end) {
    HEIC_TRY(heic_iref(p, &iref));
  }
  return HEIC_PARSE_COMPLETE;
}

static inline HeicParseResult heic_nal_header(const uint8_t *data, uint64_t n,
                                             int32_t expected_type) {
  if (n < 2 || (data[0] & 128) || !(data[1] & 7)) {
    return HEIC_PARSE_DAMAGED;
  }
  if ((data[0] & 1) || (data[1] & 248)) {
    return HEIC_PARSE_UNSUPPORTED; // Multilayer HEVC is outside this profile.
  }
  if (expected_type >= 0 && ((data[0] >> 1) & 63) != expected_type) {
    return HEIC_PARSE_DAMAGED;
  }
  return HEIC_PARSE_COMPLETE;
}

// Validate array envelopes and NAL headers, not SPS/PPS/slice semantics.
static inline HeicParseResult heic_hvcc(HeicParser *p, HeicItem *item,
                                       const HeicProperty *prop) {
  if (prop->length < 23) {
    return HEIC_PARSE_DAMAGED;
  }
  const uint8_t *h = p->data + prop->offset;
  if (h[0] != 1 || (h[13] & 0xf0) != 0xf0 || (h[15] & 0xfc) != 0xfc ||
      (h[16] & 0xfc) != 0xfc || (h[17] & 0xf8) != 0xf8 || (h[18] & 0xf8) != 0xf8) {
    return HEIC_PARSE_DAMAGED;
  }
  item->nal_length_size = (h[21] & 3) + 1;
  if (item->nal_length_size == 3 || (h[17] & 7) > 4 || (h[18] & 7) > 4) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  HeicCursor c = {p->data, prop->offset + 23, prop->offset + prop->length, false};
  uint64_t seen = 0;
  for (uint32_t i = 0; i < h[22]; i++) {
    uint8_t array = (uint8_t)heic_uint(&c, 1), type = array & 63;
    uint32_t n = (uint32_t)heic_uint(&c, 2);
    if (c.bad || (array & 64) || !n || (seen & (1ULL << type))) {
      return HEIC_PARSE_DAMAGED;
    }
    seen |= 1ULL << type;
    if (type != 32 && type != 33 && type != 34 && type != 39 && type != 40) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    for (uint32_t j = 0; j < n; j++) {
      uint64_t size = heic_uint(&c, 2);
      if (c.bad || size > c.end - c.pos) {
        return HEIC_PARSE_DAMAGED;
      }
      if (++p->info->nal_count > HEIC_MAX_NALS) {
        return HEIC_PARSE_LIMIT;
      }
      HEIC_TRY(heic_nal_header(p->data + c.pos, size, type));
      c.pos += size;
    }
  }
  uint64_t required = (1ULL << 32) | (1ULL << 33) | (1ULL << 34);
  return !c.bad && c.pos == c.end && (seen & required) == required
      ? HEIC_PARSE_COMPLETE : HEIC_PARSE_DAMAGED;
}

static inline HeicParseResult heic_properties(HeicParser *p, HeicItem *item) {
  bool ispe = false, hvcc = false;
  uint32_t singleton_types[HEIC_MAX_ASSOCIATIONS];
  uint32_t singleton_count = 0;
  for (uint32_t i = 0; i < item->association_count; i++) {
    uint16_t a = item->associations[i];
    const HeicProperty *pr = &p->info->properties[(a & 32767) - 1];
    HeicCursor c = {p->data, pr->offset, pr->offset + pr->length, false};
    // Multiple colr properties may use different colour representations.
    if (pr->type != HEIC_FOURCC('c','o','l','r')) {
      for (uint32_t j = 0; j < singleton_count; j++) {
        if (singleton_types[j] == pr->type) {
          return HEIC_PARSE_DAMAGED;
        }
      }
      singleton_types[singleton_count++] = pr->type;
    }
    if (pr->type == HEIC_FOURCC('i','s','p','e')) {
      if (heic_uint(&c, 4)) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      item->width = (uint32_t)heic_uint(&c, 4);
      item->height = (uint32_t)heic_uint(&c, 4);
      if (c.bad || c.pos != c.end || !item->width || !item->height) {
        return HEIC_PARSE_DAMAGED;
      }
      ispe = true;
    } else if (pr->type == HEIC_FOURCC('h','v','c','C')) {
      if (item->type != HEIC_FOURCC('h','v','c','1')) {
        return HEIC_PARSE_DAMAGED;
      }
      HEIC_TRY(heic_hvcc(p, item, pr));
      item->hvcc_property = a & 32767;
      hvcc = true;
    } else if (pr->type == HEIC_FOURCC('p','i','x','i')) {
      if (heic_uint(&c, 4)) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      uint32_t n = (uint32_t)heic_uint(&c, 1);
      if (!n || n > 4) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      for (uint32_t j = 0; j < n; j++) {
        uint64_t bits = heic_uint(&c, 1);
        if (!bits || bits > 16) {
          return HEIC_PARSE_UNSUPPORTED;
        }
      }
      if (c.bad || c.pos != c.end) {
        return HEIC_PARSE_DAMAGED;
      }
    } else if (pr->type == HEIC_FOURCC('i','r','o','t') ||
               pr->type == HEIC_FOURCC('i','m','i','r')) {
      uint64_t v = heic_uint(&c, 1);
      uint64_t mask = pr->type == HEIC_FOURCC('i','r','o','t') ? 3 : 1;
      if (c.bad || c.pos != c.end || (v & ~mask)) {
        return HEIC_PARSE_DAMAGED;
      }
    } else if (pr->type == HEIC_FOURCC('a','u','x','C')) {
      if (heic_uint(&c, 4)) {
        return HEIC_PARSE_UNSUPPORTED;
      }
      HEIC_TRY(heic_string(&c));
      // aux_subtype bytes are opaque, bounded by the property box.
    } else if (pr->type == HEIC_FOURCC('c','o','l','r')) {
      uint32_t type = (uint32_t)heic_uint(&c, 4);
      if (type == HEIC_FOURCC('n','c','l','x')) {
        heic_uint(&c, 2);
        heic_uint(&c, 2);
        heic_uint(&c, 2);
        uint64_t flags = heic_uint(&c, 1);
        if (c.bad || c.pos != c.end || (flags & 127)) {
          return HEIC_PARSE_DAMAGED;
        }
      } else if (type == HEIC_FOURCC('p','r','o','f') || type == HEIC_FOURCC('r','I','C','C')) {
        if (c.bad || c.pos == c.end || c.end - c.pos > HEIC_MAX_METADATA_BYTES) {
          return HEIC_PARSE_LIMIT;
        }
      } else {
        return HEIC_PARSE_UNSUPPORTED;
      }
    } else {
      // Unknown essential semantics must not be silently ignored.
      if (a & 32768) {
        return HEIC_PARSE_UNSUPPORTED;
      }
    }
  }
  if (item->image) {
    if (!ispe || (item->type == HEIC_FOURCC('h','v','c','1') && !hvcc)) {
      return HEIC_PARSE_DAMAGED;
    }
    uint64_t pixels = (uint64_t)item->width * item->height;
    if (pixels > HEIC_MAX_IMAGE_PIXELS ||
        pixels > HEIC_MAX_TOTAL_PIXELS - p->info->total_image_pixels) {
      return HEIC_PARSE_LIMIT;
    }
    p->info->total_image_pixels += pixels;
    p->info->image_count++;
    p->info->hidden_image_count += item->hidden;
    p->info->coded_image_count += item->type == HEIC_FOURCC('h','v','c','1');
    p->info->grid_count += item->type == HEIC_FOURCC('g','r','i','d');
  } else {
    if (item->bytes > HEIC_MAX_METADATA_BYTES - p->info->metadata_bytes) {
      return HEIC_PARSE_LIMIT;
    }
    p->info->metadata_bytes += item->bytes;
  }
  return HEIC_PARSE_COMPLETE;
}

// Read a small logical field across arbitrary local iloc extent boundaries.
// Extents have already been proven present and inside mdat/idat stores.
static inline bool heic_item_read(const HeicParser *p, const HeicItem *item,
                                  uint64_t pos, uint8_t *out, uint8_t n) {
  if (pos > item->bytes || n > item->bytes - pos) {
    return false;
  }
  uint8_t copied = 0;
  for (uint32_t i = 0; i < item->extent_count && copied < n; i++) {
    const HeicExtent *e = &p->info->extents[item->first_extent + i];
    if (pos >= e->length) {
      pos -= e->length;
      continue;
    }
    uint64_t take = n - copied;
    if (take > e->length - pos) {
      take = e->length - pos;
    }
    memcpy(out + copied, p->data + e->offset + pos, (size_t)take);
    copied += (uint8_t)take;
    pos = 0;
  }
  return copied == n;
}

static inline HeicParseResult heic_payloads(HeicParser *p, bool check_payload) {
  for (uint32_t i = 0; i < p->info->item_count; i++) {
    HeicItem *item = &p->info->items[i];
    for (uint32_t j = 0; j < item->extent_count; j++) {
      HeicExtent *e = &p->info->extents[item->first_extent + j];
      if (check_payload && e->offset + e->length > p->length) {
        return HEIC_PARSE_PARTIAL;
      }
      bool enclosed = item->method == 1;
      for (uint32_t k = 0; !enclosed && k < p->store_count; k++) {
        const HeicExtent *s = &p->stores[k];
        enclosed = e->offset >= s->offset && e->offset - s->offset <= s->length &&
                   e->length <= s->length - (e->offset - s->offset);
      }
      if (!enclosed) {
        return HEIC_PARSE_DAMAGED;
      }
      if (e->offset + e->length > p->info->referenced_extent) {
        p->info->referenced_extent = e->offset + e->length;
      }
    }
    HEIC_TRY(heic_properties(p, item));
    if (!check_payload) {
      continue;
    }
    if (item->type == HEIC_FOURCC('h','v','c','1')) {
      uint64_t pos = 0;
      bool vcl = false;
      while (pos < item->bytes) {
        uint8_t bytes[4];
        if (!heic_item_read(p, item, pos, bytes, item->nal_length_size)) {
          return HEIC_PARSE_DAMAGED;
        }
        uint64_t size = 0;
        for (uint8_t j = 0; j < item->nal_length_size; j++) {
          size = (size << 8) | bytes[j];
        }
        pos += item->nal_length_size;
        if (size < 2 || size > item->bytes - pos || !heic_item_read(p, item, pos, bytes, 2)) {
          return HEIC_PARSE_DAMAGED;
        }
        if (++p->info->nal_count > HEIC_MAX_NALS) {
          return HEIC_PARSE_LIMIT;
        }
        HEIC_TRY(heic_nal_header(bytes, size, -1));
        uint8_t type = (bytes[0] >> 1) & 63;
        if (type <= 31) {
          if (type < 16 || type > 21) {
            return HEIC_PARSE_UNSUPPORTED;
          }
          vcl = true;
        } else if (type < 35 || type > 40) {
          return HEIC_PARSE_UNSUPPORTED;
        }
        pos += size;
      }
      if (!vcl) {
        return HEIC_PARSE_DAMAGED;
      }
    } else if (item->type == HEIC_FOURCC('E','x','i','f')) {
      uint8_t bytes[4];
      if (!heic_item_read(p, item, 0, bytes, 4)) {
        return HEIC_PARSE_DAMAGED;
      }
      uint64_t offset = ((uint64_t)bytes[0] << 24) | ((uint64_t)bytes[1] << 16) |
                        ((uint64_t)bytes[2] << 8) | bytes[3];
      if (offset >= item->bytes - 4) {
        return HEIC_PARSE_DAMAGED;
      }
    }
  }
  // Exact sharing is allowed; partial aliasing is outside the supported profile.
  for (uint32_t i = 0; i < p->info->extent_count; i++) {
    const HeicExtent *a = &p->info->extents[i];
    for (uint32_t j = 0; j < i; j++) {
      const HeicExtent *b = &p->info->extents[j];
      if (a->offset < b->offset + b->length && b->offset < a->offset + a->length &&
          (a->offset != b->offset || a->length != b->length)) {
        return HEIC_PARSE_UNSUPPORTED;
      }
    }
  }
  return HEIC_PARSE_COMPLETE;
}

// Check all declarations, including hidden/unreferenced images. Kahn's walk
// bounds graph work without recursive traversal or repeated subtree expansion.
static inline HeicParseResult heic_graph(HeicParser *p) {
  HeicInfo *info = p->info;
  int32_t primary = heic_item_index(info, info->primary_id);
  if (primary < 0 || !info->items[primary].image || info->items[primary].hidden) {
    return HEIC_PARSE_DAMAGED;
  }
  uint16_t indegree[HEIC_MAX_ITEMS] = {0}, queue[HEIC_MAX_ITEMS];
  uint8_t depth[HEIC_MAX_ITEMS] = {0};
  for (uint32_t i = 0; i < info->edge_count; i++) {
    HeicEdge *e = &info->edges[i];
    int32_t from = heic_item_index(info, e->from_id), to = heic_item_index(info, e->to_id);
    if (from < 0 || to < 0 || from == to) {
      return HEIC_PARSE_DAMAGED;
    }
    e->from = (uint16_t)from;
    e->to = (uint16_t)to;
    if (!info->items[to].image ||
        (e->type == HEIC_FOURCC('c','d','s','c') ? info->items[from].image : !info->items[from].image)) {
      return HEIC_PARSE_DAMAGED;
    }
    if (e->type == HEIC_FOURCC('d','i','m','g') &&
        info->items[from].type != HEIC_FOURCC('g','r','i','d')) {
      return HEIC_PARSE_DAMAGED;
    }
    if (e->type == HEIC_FOURCC('a','u','x','l')) {
      bool aux = false;
      HeicItem *item = &info->items[from];
      for (uint32_t j = 0; j < item->association_count; j++) {
        aux |= info->properties[(item->associations[j] & 32767) - 1].type == HEIC_FOURCC('a','u','x','C');
      }
      if (!aux) {
        return HEIC_PARSE_DAMAGED;
      }
      info->auxiliary_count++;
    }
    info->thumbnail_count += e->type == HEIC_FOURCC('t','h','m','b');
    indegree[to]++;
  }
  uint32_t head = 0, tail = 0;
  for (uint32_t i = 0; i < info->item_count; i++) {
    if (!indegree[i]) {
      queue[tail++] = (uint16_t)i;
    }
  }
  while (head < tail) {
    uint16_t node = queue[head++];
    for (uint32_t i = 0; i < info->edge_count; i++) {
      HeicEdge *e = &info->edges[i];
      if (e->from == node) {
        if (depth[e->to] <= depth[node]) {
          depth[e->to] = depth[node] + 1;
        }
        if (depth[e->to] > HEIC_MAX_DEPTH) {
          return HEIC_PARSE_LIMIT;
        }
        if (--indegree[e->to] == 0) {
          queue[tail++] = e->to;
        }
      }
    }
  }
  if (tail != info->item_count) {
    return HEIC_PARSE_DAMAGED;
  }
  for (uint32_t i = 0; i < info->item_count; i++) {
    HeicItem *item = &info->items[i];
    if (item->type != HEIC_FOURCC('g','r','i','d')) {
      continue;
    }
    uint8_t bytes[12];
    if ((item->bytes != 8 && item->bytes != 12) ||
        !heic_item_read(p, item, 0, bytes, (uint8_t)item->bytes) || bytes[0] || (bytes[1] & 254)) {
      return HEIC_PARSE_DAMAGED;
    }
    uint32_t rows = bytes[2] + 1U, columns = bytes[3] + 1U;
    uint8_t n = (bytes[1] & 1) ? 4 : 2;
    if (item->bytes != 4U + 2U * n) {
      return HEIC_PARSE_DAMAGED;
    }
    uint32_t width = 0, height = 0;
    for (uint8_t j = 0; j < n; j++) {
      width = (width << 8) | bytes[4 + j];
      height = (height << 8) | bytes[4 + n + j];
    }
    if (width != item->width || height != item->height) {
      return HEIC_PARSE_DAMAGED;
    }
    uint32_t tiles = 0, tw = 0, th = 0;
    for (uint32_t j = 0; j < info->edge_count; j++) {
      HeicEdge *e = &info->edges[j];
      if (e->from == i && e->type == HEIC_FOURCC('d','i','m','g')) {
        HeicItem *tile = &info->items[e->to];
        // Nested derived images need separate expanded decode-work accounting.
        if (tile->type != HEIC_FOURCC('h','v','c','1')) {
          return HEIC_PARSE_UNSUPPORTED;
        }
        if (!tiles) {
          tw = tile->width;
          th = tile->height;
        }
        if (tw != tile->width || th != tile->height) {
          return HEIC_PARSE_DAMAGED;
        }
        tiles++;
      }
    }
    if (tiles != rows * columns || (uint64_t)tw * columns < width ||
        (uint64_t)th * rows < height || (uint64_t)tw * (columns - 1) >= width ||
        (uint64_t)th * (rows - 1) >= height) {
      return HEIC_PARSE_DAMAGED;
    }
  }
  return HEIC_PARSE_COMPLETE;
}

// Borrowed immutable bytes; offsets are header-relative, never physical block
// positions. The endpoint is the end of a finite box enclosing all local item
// extents. Optional unreferenced trailers cannot be inferred (minimum extent).
static inline HeicParseResult heic_parse(const uint8_t *data, uint64_t length,
                                        uint64_t maximum_size, HeicInfo *info) {
  return heic_parse_mode(data, length, maximum_size, info, false);
}

// This proves bounded declarations and store membership only. Fragment search
// may use them as constraints, never as evidence that payload bytes are valid.
static inline HeicParseResult heic_parse_metadata(const uint8_t *data, uint64_t length,
                                                 uint64_t maximum_size, HeicInfo *info) {
  return heic_parse_mode(data, length, maximum_size, info, true);
}

static inline HeicParseResult heic_parse_mode(const uint8_t *data, uint64_t length,
    uint64_t maximum_size, HeicInfo *info, bool metadata_only) {
  if (!info) {
    return HEIC_PARSE_INVALID;
  }
  memset(info, 0, sizeof(*info));
  info->extent_is_minimum = true;
  if (!data || length < 12 || length > SIZE_MAX ||
      memcmp(data + 4, "ftyp", 4) != 0) {
    return HEIC_PARSE_INVALID;
  }
  HeicParser p = {0};
  p.data = data;
  p.length = length;
  p.maximum = maximum_size;
  p.info = info;
  HeicBox ftyp;
  HEIC_TRY(heic_box(&p, 0, UINT64_MAX, &ftyp));
  if (ftyp.end - ftyp.payload < 8 || (ftyp.end - ftyp.payload) % 4) {
    return HEIC_PARSE_INVALID;
  }
  if (ftyp.end - ftyp.payload > HEIC_MAX_STRING) {
    return HEIC_PARSE_LIMIT;
  }
  bool brand = false;
  HeicCursor c = heic_cursor(&p, &ftyp);
  uint32_t major = (uint32_t)heic_uint(&c, 4);
  heic_uint(&c, 4);
  brand = major == HEIC_FOURCC('h','e','i','c') || major == HEIC_FOURCC('h','e','i','x');
  while (c.pos < c.end) {
    uint32_t b = (uint32_t)heic_uint(&c, 4);
    brand |= b == HEIC_FOURCC('h','e','i','c') || b == HEIC_FOURCC('h','e','i','x');
  }
  if (!brand) {
    return HEIC_PARSE_UNSUPPORTED;
  }
  info->header_valid = true;
  info->metadata_end = ftyp.end;
  bool meta = false;
  uint64_t pos = ftyp.end;
  for (uint32_t top = 0; top < HEIC_MAX_BOXES; top++) {
    HeicBox b = {0};
    HeicParseResult box_result = heic_box(&p, pos, UINT64_MAX, &b);
    // Only an mdat body may be absent in metadata mode. Its entire header
    // must have been read, and every enclosing size limit still applies.
    if (box_result != HEIC_PARSE_COMPLETE
        && !(metadata_only && box_result == HEIC_PARSE_PARTIAL
             && b.type == HEIC_FOURCC('m','d','a','t') && b.payload
             && b.payload <= length && b.end <= maximum_size)) {
      return box_result;
    }
    if (b.type == HEIC_FOURCC('m','e','t','a')) {
      if (meta) {
        return HEIC_PARSE_DAMAGED;
      }
      HEIC_TRY(heic_meta(&p, &b));
      meta = true;
      info->metadata_end = b.end;
    } else if (b.type == HEIC_FOURCC('m','d','a','t')) {
      if (p.store_count == HEIC_MAX_STORES) {
        return HEIC_PARSE_LIMIT;
      }
      p.stores[p.store_count].offset = b.payload;
      p.stores[p.store_count++].length = b.end - b.payload;
      if (b.payload > info->metadata_end) {
        info->metadata_end = b.payload;
      }
    } else if (b.type != HEIC_FOURCC('f','r','e','e') && b.type != HEIC_FOURCC('s','k','i','p')) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    pos = b.end;
    if (meta && pos >= info->required_extent) {
      HEIC_TRY(heic_payloads(&p, !metadata_only));
      if (!metadata_only) {
        HEIC_TRY(heic_graph(&p));
      }
      info->file_extent = pos;
      info->metadata_complete = true;
      info->structural_complete = !metadata_only;
      return HEIC_PARSE_COMPLETE;
    }
  }
  return HEIC_PARSE_LIMIT;
}

#undef HEIC_TRY

#if defined(HAVE_SCALPEL_HEIC_DECODER)
#include <limits.h>
#include <stdlib.h>
#include <errno.h>
#include <stdatomic.h>
#include <time.h>
#include <openssl/evp.h>
#include <libde265/de265.h>
#include <libde265/scalpel-guard.h>
#if DE265_SCALPEL_GUARD_VERSION != 2u
#error "HEIC requires the matching private guarded decoder"
#endif

#define HEIC_DECODE_STATE_VERSION UINT64_C(0x4845494344454332)
#define HEIC_DECODE_ITEM_NALS 256U
#define HEIC_DECODE_NAL_BYTES (16U * 1024U * 1024U)
#define HEIC_DECODE_MEMORY (128ULL * 1024 * 1024)
#define HEIC_DECODE_WORK (1024ULL * 1024 * 1024)
#define HEIC_DECODE_CONCURRENT 4U

static atomic_uint heic_decode_active = 0;

typedef struct HeicDecodeProgress {
  uint64_t version;
  uint64_t item_work[HEIC_MAX_ITEMS];
  uint64_t item_pixels[HEIC_MAX_ITEMS];
  uint8_t complete[HEIC_MAX_ITEMS / 8];
  uint8_t digest[HEIC_MAX_ITEMS][32];
} HeicDecodeProgress;

typedef struct HeicDecodeLimits {
  uint64_t memory_bytes, work_units;
  int (*stop)(void *context);
  void *context;
} HeicDecodeLimits;

static inline bool heic_copy_item(const uint8_t *data, uint64_t length,
                                 const HeicInfo *info, const HeicItem *item,
                                 uint64_t offset, uint64_t count, uint8_t *out);
static inline bool heic_item_digest(const uint8_t *data, uint64_t length,
                                   const HeicInfo *info, const HeicItem *item,
                                   uint8_t digest[32]);
static inline bool heic_progress_sane(const HeicDecodeProgress *progress);
static inline void heic_progress_prepare(HeicDecodeProgress *progress);
static inline bool heic_progress_matches(const HeicDecodeProgress *progress,
                                         uint32_t index, const uint8_t digest[32]);
static inline bool heic_decoder_clean(de265_decoder_context *decoder);
static inline HeicParseResult heic_decoder_reserve(const HeicDecodeLimits *limits);
static inline HeicParseResult heic_decode_item(const uint8_t *data, uint64_t length,
                                               const HeicInfo *info, const HeicItem *item,
                                               const HeicDecodeLimits *limits,
                                               de265_guard *guard);
static inline HeicParseResult heic_validate(const uint8_t *data, uint64_t length,
                                            uint64_t maximum, HeicInfo *info,
                                            HeicDecodeProgress *progress,
                                            const HeicDecodeLimits *limits);
static inline HeicParseResult heic_decode_items(const uint8_t *data, uint64_t length,
    HeicInfo *info, HeicDecodeProgress *progress, const HeicDecodeLimits *limits,
    bool offset_order);

// Copy a bounded range without assuming an item occupies a single iloc extent.
// The caller provides storage; physical or candidate mappings are not changed.
static inline bool heic_copy_item(const uint8_t *data, uint64_t length,
                                 const HeicInfo *info, const HeicItem *item,
                                 uint64_t offset, uint64_t count, uint8_t *out) {
  if (!data || !info || !item || (!out && count) || length > SIZE_MAX
      || info->extent_count > HEIC_MAX_EXTENTS
      || offset > item->bytes || count > item->bytes - offset
      || item->first_extent > info->extent_count
      || item->extent_count > info->extent_count - item->first_extent) {
    return false;
  }
  uint64_t copied = 0;
  for (uint32_t i = 0; i < item->extent_count && copied < count; i++) {
    const HeicExtent *extent = &info->extents[item->first_extent + i];
    if (extent->offset > length || extent->length > length - extent->offset) {
      return false;
    }
    if (offset >= extent->length) {
      offset -= extent->length;
      continue;
    }
    uint64_t take = extent->length - offset;
    if (take > count - copied) {
      take = count - copied;
    }
    memcpy(out + copied, data + extent->offset + offset, (size_t)take);
    copied += take;
    offset = 0;
  }
  return copied == count;
}

// Bind retained decoding evidence to current payload, item identity and all
// associated properties. Repositioning identical bytes may reuse this evidence;
// changed bytes or properties cannot. This is not an authenticity checksum.
static inline bool heic_item_digest(const uint8_t *data, uint64_t length,
                                   const HeicInfo *info, const HeicItem *item,
                                   uint8_t digest[32]) {
  if (!data || !info || !item || length > SIZE_MAX
      || !digest || info->extent_count > HEIC_MAX_EXTENTS
      || info->property_count > HEIC_MAX_PROPERTIES
      || item->association_count > HEIC_MAX_ASSOCIATIONS
      || item->first_extent > info->extent_count
      || item->extent_count > info->extent_count - item->first_extent) {
    return false;
  }
  EVP_MD_CTX *hash = EVP_MD_CTX_new();
  if (!hash) {
    return false;
  }
  const uint8_t tag[] = "Scalpel3 strict HEIC item v2";
  uint8_t identity[20];
  uint32_t fields[5] = {item->id, item->type, item->width, item->height,
                        item->nal_length_size};
  for (uint32_t i = 0; i < 5; i++) {
    for (uint32_t j = 0; j < 4; j++) {
      identity[4 * i + j] = (uint8_t)(fields[i] >> (24 - 8 * j));
    }
  }
  bool ok = EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1
      && EVP_DigestUpdate(hash, tag, sizeof(tag)) == 1
      && EVP_DigestUpdate(hash, identity, sizeof(identity)) == 1;
  for (uint32_t i = 0; ok && i < item->association_count; i++) {
    uint32_t index = item->associations[i] & 32767;
    if (!index || index > info->property_count) {
      ok = false;
      break;
    }
    const HeicProperty *property = &info->properties[index - 1];
    if (property->offset > length || property->length > length - property->offset) {
      ok = false;
      break;
    }
    uint8_t framing[14];
    framing[0] = (uint8_t)(item->associations[i] >> 8);
    framing[1] = (uint8_t)item->associations[i];
    for (uint32_t j = 0; j < 4; j++) {
      framing[2 + j] = (uint8_t)(property->type >> (24 - 8 * j));
    }
    for (uint32_t j = 0; j < 8; j++) {
      framing[6 + j] = (uint8_t)(property->length >> (56 - 8 * j));
    }
    ok = EVP_DigestUpdate(hash, framing, sizeof(framing)) == 1
        && EVP_DigestUpdate(hash, data + property->offset, (size_t)property->length) == 1;
  }
  uint64_t total = 0;
  for (uint32_t i = 0; ok && i < item->extent_count; i++) {
    const HeicExtent *extent = &info->extents[item->first_extent + i];
    if (extent->offset > length || extent->length > length - extent->offset
        || total > item->bytes || extent->length > item->bytes - total) {
      ok = false;
      break;
    }
    ok = EVP_DigestUpdate(hash, data + extent->offset, (size_t)extent->length) == 1;
    total += extent->length;
  }
  unsigned int size = 0;
  ok = ok && total == item->bytes && EVP_DigestFinal_ex(hash, digest, &size) == 1
      && size == 32;
  EVP_MD_CTX_free(hash);
  return ok;
}

static inline bool heic_progress_sane(const HeicDecodeProgress *progress) {
  if (!progress || progress->version != HEIC_DECODE_STATE_VERSION) {
    return false;
  }
  uint64_t total = 0;
  uint64_t pixels = 0;
  for (uint32_t i = 0; i < HEIC_MAX_ITEMS; i++) {
    bool complete = (progress->complete[i / 8] & (1U << (i % 8))) != 0;
    if (progress->item_work[i] > HEIC_DECODE_WORK - total
        || progress->item_pixels[i] > HEIC_MAX_TOTAL_PIXELS - pixels
        || (!complete && (progress->item_work[i] || progress->item_pixels[i]))
        || (complete && (!progress->item_work[i] || !progress->item_pixels[i]))) {
      return false;
    }
    total += progress->item_work[i];
    pixels += progress->item_pixels[i];
  }
  return true;
}

static inline void heic_progress_prepare(HeicDecodeProgress *progress) {
  if (!heic_progress_sane(progress)) {
    memset(progress, 0, sizeof(*progress));
    progress->version = HEIC_DECODE_STATE_VERSION;
  }
}

static inline bool heic_progress_matches(const HeicDecodeProgress *progress,
                                         uint32_t index, const uint8_t digest[32]) {
  return heic_progress_sane(progress) && index < HEIC_MAX_ITEMS
      && (progress->complete[index / 8] & (1U << (index % 8)))
      && memcmp(progress->digest[index], digest, 32) == 0;
}

// Any codec warning invalidates strict decoding, including concealment or a
// queue overflow warning. Only the supported sequential API is used here.
static inline bool heic_decoder_clean(de265_decoder_context *decoder) {
  return de265_get_warning(decoder) == DE265_OK;
}

// Bound aggregate codec requests independently of the number of carver workers.
// No decoder/cache lock is held while waiting, and checkpoint requests can
// interrupt the wait. Candidate input storage remains owned by the backend.
static inline HeicParseResult heic_decoder_reserve(const HeicDecodeLimits *limits) {
  for (;;) {
    if (limits->stop && limits->stop(limits->context)) {
      return HEIC_PARSE_INTERRUPTED;
    }
    unsigned int active = atomic_load_explicit(&heic_decode_active, memory_order_relaxed);
    if (active < HEIC_DECODE_CONCURRENT
        && atomic_compare_exchange_weak_explicit(&heic_decode_active, &active, active + 1,
             memory_order_acquire, memory_order_relaxed)) {
      return HEIC_PARSE_COMPLETE;
    }
    const struct timespec wait = {0, 10000000};
    if (nanosleep(&wait, NULL) != 0 && errno != EINTR) {
      return HEIC_PARSE_LIMIT;
    }
  }
}

// The caller binds a private guard before entering this function and keeps it
// bound until destruction. No reset, streaming-byte API or codec worker is used.
// A fresh context contains one independently coded item, including hidden tiles.
static inline HeicParseResult heic_decode_item(const uint8_t *data, uint64_t length,
                                               const HeicInfo *info, const HeicItem *item,
                                               const HeicDecodeLimits *limits,
                                               de265_guard *guard) {
  if (limits->stop && limits->stop(limits->context)) {
    return HEIC_PARSE_INTERRUPTED;
  }
  if (!item->hvcc_property || item->hvcc_property > info->property_count
      || !item->bytes || item->bytes > HEIC_MAX_ITEM_BYTES) {
    return HEIC_PARSE_LIMIT;
  }
  const HeicProperty *hvcc = &info->properties[item->hvcc_property - 1];
  if (hvcc->offset > length || hvcc->length > length - hvcc->offset || hvcc->length < 23) {
    return HEIC_PARSE_DAMAGED;
  }
  const uint8_t *h = data + hvcc->offset;
  const uint8_t *parameter[3] = {NULL, NULL, NULL};
  uint32_t parameter_size[3] = {0, 0, 0};
  HeicCursor c = {data, hvcc->offset + 23, hvcc->offset + hvcc->length, false};
  for (uint32_t i = 0; i < h[22]; i++) {
    uint32_t type = (uint32_t)heic_uint(&c, 1) & 63;
    uint32_t count = (uint32_t)heic_uint(&c, 2);
    // First strict profile has exactly one VPS/SPS/PPS and no configuration SEI.
    if (c.bad || type < 32 || type > 34 || count != 1 || parameter[type - 32]) {
      return HEIC_PARSE_UNSUPPORTED;
    }
    uint64_t size = heic_uint(&c, 2);
    if (c.bad || size < 2 || size > c.end - c.pos) {
      return HEIC_PARSE_DAMAGED;
    }
    parameter[type - 32] = data + c.pos;
    parameter_size[type - 32] = (uint32_t)size;
    c.pos += size;
  }
  if (c.bad || c.pos != c.end || !parameter[0] || !parameter[1] || !parameter[2]) {
    return HEIC_PARSE_DAMAGED;
  }
  // This is an expected resource refusal, not a fatal backend allocation.
  uint8_t *payload = malloc((size_t)item->bytes);
  if (!payload) {
    return HEIC_PARSE_LIMIT;
  }
  if (!heic_copy_item(data, length, info, item, 0, item->bytes, payload)) {
    free(payload);
    return HEIC_PARSE_DAMAGED;
  }
  de265_decoder_context *decoder = de265_guard_new_decoder(guard);
  if (!decoder) {
    free(payload);
    return HEIC_PARSE_LIMIT;
  }
  de265_security_limits codec_limits = {1, 8U * 1024U * 1024U, HEIC_DECODE_NAL_BYTES, 32};
  de265_set_security_limits(decoder, &codec_limits);
  de265_set_parameter_bool(decoder, DE265_DECODER_PARAM_SUPPRESS_FAULTY_PICTURES, 1);
  de265_set_parameter_bool(decoder, DE265_DECODER_PARAM_BOOL_SEI_CHECK_HASH, 1);
  bool ok = true;
  bool interrupted = false;
  uint32_t pushes = 0, pictures = 0;
  for (uint32_t i = 0; i < 3 && ok; i++) {
    if ((parameter[i][1] & 7) != 1) {
      ok = false;
      break;
    }
    ok = de265_push_NAL(decoder, parameter[i], (int)parameter_size[i], 0, NULL) == DE265_OK
        && heic_decoder_clean(decoder);
    pushes++;
  }
  uint64_t position = 0;
  while (ok && position < item->bytes) {
    if (limits->stop && limits->stop(limits->context)) {
      interrupted = true;
      break;
    }
    if (!item->nal_length_size || item->nal_length_size > 4
        || item->nal_length_size > item->bytes - position) {
      ok = false;
      break;
    }
    uint32_t size = 0;
    for (uint32_t i = 0; i < item->nal_length_size; i++) {
      size = (size << 8) | payload[position++];
    }
    if (size < 2 || size > item->bytes - position || size > HEIC_DECODE_NAL_BYTES
        || pushes == HEIC_DECODE_ITEM_NALS || (payload[position + 1] & 7) != 1
        || heic_nal_header(payload + position, size, -1) != HEIC_PARSE_COMPLETE) {
      ok = false;
      break;
    }
    ok = de265_push_NAL(decoder, payload + position, (int)size, 0, NULL) == DE265_OK
        && heic_decoder_clean(decoder);
    position += size;
    pushes++;
  }
  ok = ok && position == item->bytes;
  if (ok) {
    ok = de265_flush_data(decoder) == DE265_OK && heic_decoder_clean(decoder);
  }
  int more = 1;
  uint32_t steps = 0;
  while (ok && more && steps++ < 2 * pushes + 16) {
    if (limits->stop && limits->stop(limits->context)) {
      interrupted = true;
      break;
    }
    more = 0;
    ok = de265_decode(decoder, &more) == DE265_OK && heic_decoder_clean(decoder);
    if (!ok) {
      break;
    }
    const struct de265_image *image = de265_peek_next_picture(decoder);
    if (image) {
      pictures++;
      uint32_t chroma = h[16] & 3;
      ok = pictures == 1 && de265_get_image_width(image, 0) == (int)item->width
          && de265_get_image_height(image, 0) == (int)item->height
          && (uint32_t)de265_get_chroma_format(image) == chroma
          && de265_get_bits_per_pixel(image, 0) == 8 + (h[17] & 7)
          && de265_guard_picture_complete(decoder, image);
      for (uint32_t plane = 0; ok && plane < (chroma ? 3U : 1U); plane++) {
        int stride = 0;
        ok = de265_get_image_plane(image, (int)plane, &stride) != NULL && stride > 0
            && de265_get_image_width(image, (int)plane) > 0
            && de265_get_image_height(image, (int)plane) > 0
            && (!plane || de265_get_bits_per_pixel(image, (int)plane) == 8 + (h[18] & 7));
      }
      de265_release_next_picture(decoder);
    }
  }
  ok = ok && !more && pictures == 1 && heic_decoder_clean(decoder)
      && de265_get_number_of_input_bytes_pending(decoder) == 0
      && de265_get_number_of_NAL_units_pending(decoder) == 0;
  ok = de265_free_decoder(decoder) == DE265_OK && ok;
  free(payload);
  if (interrupted || (limits->stop && limits->stop(limits->context))) {
    return HEIC_PARSE_INTERRUPTED;
  }
  return ok ? HEIC_PARSE_COMPLETE : HEIC_PARSE_DAMAGED;
}

// Decode every coded item, not just the displayed primary image. Retained item
// proofs are re-bound to current bytes on each call. Only completed item work is
// saved; an interrupted item restarts with a fresh decoder and unchanged bytes.
static inline HeicParseResult heic_validate(const uint8_t *data, uint64_t length,
                                            uint64_t maximum, HeicInfo *info,
                                            HeicDecodeProgress *progress,
                                            const HeicDecodeLimits *limits) {
  HeicParseResult result = heic_parse(data, length, maximum, info);
  if (result != HEIC_PARSE_COMPLETE) {
    return result;
  }
  return heic_decode_items(data, length, info, progress, limits, false);
}

// Search can decode independent items before all other item bytes are found.
// Its result alone never proves container completeness or validates a file.
static inline HeicParseResult heic_decode_items(const uint8_t *data, uint64_t length,
    HeicInfo *info, HeicDecodeProgress *progress, const HeicDecodeLimits *limits,
    bool offset_order) {
  HeicParseResult result;
  HeicDecodeLimits defaults = {HEIC_DECODE_MEMORY, HEIC_DECODE_WORK, NULL, NULL};
  if (!limits) {
    limits = &defaults;
  }
  if (!limits->memory_bytes || limits->memory_bytes > HEIC_DECODE_MEMORY
      || !limits->work_units || limits->work_units > HEIC_DECODE_WORK
      || de265_guard_version() != DE265_SCALPEL_GUARD_VERSION) {
    return HEIC_PARSE_LIMIT;
  }
  HeicDecodeProgress local = {0};
  if (!progress) {
    progress = &local;
  }
  heic_progress_prepare(progress);
  uint8_t digests[HEIC_MAX_ITEMS][32];
  uint64_t committed_work = 0, committed_pixels = 0;
  uint32_t remaining = 0;
  for (uint32_t i = 0; i < HEIC_MAX_ITEMS; i++) {
    if (limits->stop && limits->stop(limits->context)) {
      return HEIC_PARSE_INTERRUPTED;
    }
    bool coded = i < info->item_count && info->items[i].type == HEIC_FOURCC('h','v','c','1');
    if (coded && !heic_item_digest(data, length, info, &info->items[i], digests[i])) {
      return HEIC_PARSE_LIMIT;
    }
    if (coded && heic_progress_matches(progress, i, digests[i])) {
      committed_work += progress->item_work[i];
      committed_pixels += progress->item_pixels[i];
    }
    else {
      progress->complete[i / 8] &= (uint8_t)~(1U << (i % 8));
      progress->item_work[i] = 0;
      progress->item_pixels[i] = 0;
      memset(progress->digest[i], 0, 32);
      remaining += coded;
    }
  }
  if (committed_work > limits->work_units || committed_pixels > HEIC_MAX_TOTAL_PIXELS) {
    return HEIC_PARSE_LIMIT;
  }
  if (!remaining) {
    info->payload_decoded = true;
    return HEIC_PARSE_COMPLETE;
  }
  if (committed_work == limits->work_units || committed_pixels == HEIC_MAX_TOTAL_PIXELS) {
    return HEIC_PARSE_LIMIT;
  }
  result = heic_decoder_reserve(limits);
  if (result != HEIC_PARSE_COMPLETE) {
    return result;
  }
  de265_guard *guard = de265_guard_begin(limits->memory_bytes,
      limits->work_units - committed_work, HEIC_MAX_TOTAL_PIXELS - committed_pixels,
      remaining, limits->stop, limits->context);
  if (!guard) {
    atomic_fetch_sub_explicit(&heic_decode_active, 1, memory_order_release);
    return HEIC_PARSE_LIMIT;
  }
  uint16_t order[HEIC_MAX_ITEMS];
  uint64_t first[HEIC_MAX_ITEMS];
  for (uint32_t i = 0; i < info->item_count; i++) {
    order[i] = (uint16_t)i;
    first[i] = UINT64_MAX;
    for (uint32_t j = 0; j < info->items[i].extent_count; j++) {
      uint64_t at = info->extents[info->items[i].first_extent + j].offset;
      if (at < first[i]) {
        first[i] = at;
      }
    }
    if (offset_order) {
      uint32_t j = i;
      while (j && first[order[j]] < first[order[j - 1]]) {
        uint16_t previous = order[j - 1];
        order[j - 1] = order[j];
        order[j--] = previous;
      }
    }
  }
  for (uint32_t n = 0; n < info->item_count; n++) {
    uint32_t i = order[n];
    const HeicItem *item = &info->items[i];
    if (item->type != HEIC_FOURCC('h','v','c','1')
        || heic_progress_matches(progress, i, digests[i])) {
      continue;
    }
    uint64_t work = de265_guard_work_used(guard);
    uint64_t pixels = de265_guard_pixels_used(guard);
    result = heic_decode_item(data, length, info, item, limits, guard);
    if (result != HEIC_PARSE_COMPLETE || de265_guard_get_status(guard) != DE265_GUARD_OK) {
      break;
    }
    work = de265_guard_work_used(guard) - work;
    pixels = de265_guard_pixels_used(guard) - pixels;
    if (!work || !pixels || work > limits->work_units - committed_work
        || pixels > HEIC_MAX_TOTAL_PIXELS - committed_pixels) {
      result = HEIC_PARSE_LIMIT;
      break;
    }
    progress->item_work[i] = work;
    progress->item_pixels[i] = pixels;
    progress->complete[i / 8] |= (uint8_t)(1U << (i % 8));
    memcpy(progress->digest[i], digests[i], 32);
    committed_work += work;
    committed_pixels += pixels;
  }
  de265_guard_status status = de265_guard_end(guard);
  atomic_fetch_sub_explicit(&heic_decode_active, 1, memory_order_release);
  if (status == DE265_GUARD_CANCEL) {
    result = HEIC_PARSE_INTERRUPTED;
  }
  else if (status == DE265_GUARD_UNSUPPORTED) {
    result = HEIC_PARSE_UNSUPPORTED;
  }
  else if (status != DE265_GUARD_OK) {
    result = HEIC_PARSE_LIMIT;
  }
  info->payload_decoded = result == HEIC_PARSE_COMPLETE;
  return result;
}

// Search state records completed proposals as well as the current proposal.
// A checkpoint can repeat an interrupted item, but not its completed siblings
// or an already rejected split. Physical eligibility belongs to the reader.
#define HEIC_SEARCH_VERSION UINT64_C(0x4845494353524303)
#define HEIC_SEARCH_DISPLACEMENTS 256U
#define HEIC_SEARCH_TRIALS 65536U
#define HEIC_SEARCH_RUNS 32U
#define HEIC_SEARCH_LOCAL_DISTANCE 1024U
typedef bool (*HeicPhysicalRead)(void *, uint64_t, uint64_t, uint8_t *);
typedef struct HeicDisplacement {
  int64_t delta;
  uint64_t maximum_split;
} HeicDisplacement;
typedef struct HeicRun {
  uint64_t logical, physical;
} HeicRun;
typedef struct HeicFragmentSearch {
  uint64_t version, header, image_size, maximum, file_extent, metadata_end;
  uint64_t next_block, anchor, logical, split, lower_split;
  uint32_t blocksize, next_item, trials, displacement_count, run_count, local_cursor;
  uint64_t prefix_length, repair_end;
  bool active, complete, base_checked;
  uint8_t metadata_digest[32];
  HeicDisplacement displacements[HEIC_SEARCH_DISPLACEMENTS];
  HeicRun runs[HEIC_SEARCH_RUNS];
  HeicDecodeProgress progress;
} HeicFragmentSearch;

// Internal HEIC transaction, not a validator/backend callback. NULL data means
// a checked prefix; non-NULL data is a complete strict-decoded proposal.
// Resource refusal retains the current trial; eligibility rejection does not.
typedef enum HeicAdoptResult {
  HEIC_ADOPT_REJECTED,
  HEIC_ADOPT_ACCEPTED,
  HEIC_ADOPT_RETRY
} HeicAdoptResult;
typedef HeicAdoptResult (*HeicFragmentAdopt)(void *, const HeicFragmentSearch *, const uint8_t *);

static inline bool heic_search_sane(const HeicFragmentSearch *saved);
static inline bool heic_search_shape(const HeicFragmentSearch *saved);
static inline bool heic_search_actual(const HeicFragmentSearch *saved, uint64_t logical,
                                      bool proposed, uint64_t *actual);
static inline bool heic_search_base_read(const HeicFragmentSearch *saved,
    HeicPhysicalRead read, void *context, uint64_t length, uint8_t *data);
static inline uint64_t heic_decoded_prefix(const HeicInfo *info, const HeicDecodeProgress *progress);
static inline uint64_t heic_first_unverified_end(const HeicInfo *info,
                                                 const HeicDecodeProgress *progress);
static inline bool heic_search_read(const HeicFragmentSearch *saved,
    HeicPhysicalRead read, void *context, uint8_t *data);
static inline HeicParseResult heic_search_fragments(HeicFragmentSearch *saved,
    uint64_t header, uint32_t blocksize, uint64_t image_size, uint64_t maximum,
    HeicPhysicalRead read, void *context, const HeicDecodeLimits *limits,
    uint8_t **recovered);
static inline HeicParseResult heic_search_fragments_adopt(HeicFragmentSearch *saved,
    uint64_t header, uint32_t blocksize, uint64_t image_size, uint64_t maximum,
    HeicPhysicalRead read, void *context, const HeicDecodeLimits *limits,
    uint8_t **recovered, HeicFragmentAdopt adopt, void *adoption_context);

static inline bool heic_search_sane(const HeicFragmentSearch *saved) {
  if (!saved || saved->version != HEIC_SEARCH_VERSION || !saved->blocksize
      || !saved->image_size || saved->image_size > INT64_MAX
      || !saved->maximum || saved->maximum > HEIC_MAX_TOTAL_BYTES
      || !saved->file_extent || saved->file_extent > saved->maximum
      || !saved->metadata_end || saved->metadata_end > saved->file_extent
      || saved->metadata_end > HEIC_MAX_METADATA_BYTES
      || saved->next_item > HEIC_MAX_ITEMS || saved->trials > HEIC_SEARCH_TRIALS
      || saved->displacement_count > HEIC_SEARCH_DISPLACEMENTS
      || saved->local_cursor > 2 * HEIC_SEARCH_LOCAL_DISTANCE
      || !saved->run_count || saved->run_count > HEIC_SEARCH_RUNS
      || saved->prefix_length < saved->metadata_end || saved->prefix_length > saved->file_extent
      || !saved->repair_end || saved->repair_end > saved->file_extent
      || !heic_progress_sane(&saved->progress)) {
    return false;
  }
  uint64_t blocks = (saved->image_size - 1) / saved->blocksize + 1;
  uint64_t file_blocks = (saved->file_extent - 1) / saved->blocksize + 1;
  if (saved->header >= blocks || saved->next_block > blocks
      || (saved->complete && !saved->active)
      || (saved->active && (!saved->split || saved->split < saved->lower_split
           || saved->split > saved->logical || saved->logical >= file_blocks
           || saved->anchor >= blocks || !saved->lower_split
           || saved->lower_split < (saved->prefix_length - 1) / saved->blocksize + 1))) {
    return false;
  }
  for (uint32_t i = 0; i < saved->displacement_count; i++) {
    if (!saved->displacements[i].maximum_split
        || saved->displacements[i].maximum_split >= file_blocks) {
      return false;
    }
  }
  for (uint32_t i = 0; i < saved->run_count; i++) {
    if (saved->runs[i].physical >= blocks || saved->runs[i].logical >= file_blocks
        || (!i && (saved->runs[i].logical || saved->runs[i].physical != saved->header))
        || (i && saved->runs[i].logical <= saved->runs[i - 1].logical)) {
      return false;
    }
    uint64_t start = saved->runs[i].logical * saved->blocksize;
    uint64_t end = i + 1 == saved->run_count ? saved->prefix_length
        : saved->runs[i + 1].logical * saved->blocksize;
    uint64_t physical = saved->runs[i].physical * saved->blocksize;
    if (start >= saved->prefix_length || end <= start || end > saved->prefix_length
        || end - start > saved->image_size - physical
        || (!i && end < saved->metadata_end)) {
      return false;
    }
    for (uint32_t j = 0; j < i; j++) {
      uint64_t other = saved->runs[j].physical * saved->blocksize;
      uint64_t other_size = (saved->runs[j + 1].logical - saved->runs[j].logical) * saved->blocksize;
      if (physical < other + other_size && other < physical + end - start) {
        return false;
      }
    }
  }
  return true;
}

static inline bool heic_search_actual(const HeicFragmentSearch *saved, uint64_t logical,
                                      bool proposed, uint64_t *actual) {
  if (proposed && saved->active && logical >= saved->split) {
    if (saved->anchor < saved->logical - saved->split) {
      return false;
    }
    uint64_t start = saved->anchor - (saved->logical - saved->split);
    if (logical - saved->split > UINT64_MAX - start) {
      return false;
    }
    *actual = start + logical - saved->split;
    return true;
  }
  uint32_t index = 0;
  while (index + 1 < saved->run_count && saved->runs[index + 1].logical <= logical) {
    index++;
  }
  if (!saved->run_count || logical < saved->runs[index].logical
      || logical - saved->runs[index].logical > UINT64_MAX - saved->runs[index].physical) {
    return false;
  }
  *actual = saved->runs[index].physical + logical - saved->runs[index].logical;
  return true;
}

static inline bool heic_search_shape(const HeicFragmentSearch *saved) {
  if (!saved->active || !saved->split || saved->split > saved->logical
      || saved->anchor < saved->logical - saved->split
      || saved->split > UINT64_MAX / saved->blocksize) {
    return false;
  }
  uint64_t prefix = saved->split * saved->blocksize;
  uint64_t tail_block = saved->anchor - (saved->logical - saved->split);
  if (prefix < saved->metadata_end || prefix >= saved->file_extent
      || saved->header > (saved->image_size - 1) / saved->blocksize
      || tail_block > (saved->image_size - 1) / saved->blocksize) {
    return false;
  }
  HeicExtent ranges[HEIC_SEARCH_RUNS + 1];
  uint32_t count = 0;
  for (uint32_t i = 0; i < saved->run_count && saved->runs[i].logical < saved->split; i++) {
    uint64_t end = saved->split;
    if (i + 1 < saved->run_count && saved->runs[i + 1].logical < end) {
      end = saved->runs[i + 1].logical;
    }
    ranges[count++] = (HeicExtent){saved->runs[i].physical * saved->blocksize,
        (end - saved->runs[i].logical) * saved->blocksize};
  }
  ranges[count++] = (HeicExtent){tail_block * saved->blocksize, saved->file_extent - prefix};
  for (uint32_t i = 0; i < count; i++) {
    if (ranges[i].offset >= saved->image_size
        || ranges[i].length > saved->image_size - ranges[i].offset) {
      return false;
    }
    for (uint32_t j = 0; j < i; j++) {
      if (ranges[i].offset < ranges[j].offset + ranges[j].length
          && ranges[j].offset < ranges[i].offset + ranges[i].length) {
        return false;
      }
    }
  }
  return true;
}

static inline bool heic_search_base_read(const HeicFragmentSearch *saved,
    HeicPhysicalRead read, void *context, uint64_t length, uint8_t *data) {
  for (uint32_t i = 0; i < saved->run_count; i++) {
    uint64_t start = saved->runs[i].logical * saved->blocksize;
    if (start >= length) {
      break;
    }
    uint64_t end = length;
    if (i + 1 < saved->run_count && saved->runs[i + 1].logical * saved->blocksize < end) {
      end = saved->runs[i + 1].logical * saved->blocksize;
    }
    if (!read(context, saved->runs[i].physical * saved->blocksize, end - start,
              data ? data + start : NULL)) {
      return false;
    }
  }
  return true;
}

static inline bool heic_search_read(const HeicFragmentSearch *saved,
    HeicPhysicalRead read, void *context, uint8_t *data) {
  if (!heic_search_shape(saved)) {
    return false;
  }
  uint64_t prefix = saved->split * saved->blocksize;
  uint64_t tail = (saved->anchor - (saved->logical - saved->split)) * saved->blocksize;
  return heic_search_base_read(saved, read, context, prefix, data)
      && read(context, tail, saved->file_extent - prefix, data ? data + prefix : NULL);
}

// Called only after a completed item pass has rebound all proof digests.
// Noncoded bytes still rely on locality and require final container checks.
static inline uint64_t heic_decoded_prefix(const HeicInfo *info, const HeicDecodeProgress *progress) {
  uint64_t first_unknown = info->file_extent, last_known = info->metadata_end;
  for (uint32_t i = 0; i < info->item_count; i++) {
    const HeicItem *item = &info->items[i];
    if (item->type != HEIC_FOURCC('h','v','c','1')) {
      continue;
    }
    bool complete = (progress->complete[i / 8] & (1U << (i % 8))) != 0;
    for (uint32_t j = 0; j < item->extent_count; j++) {
      const HeicExtent *e = &info->extents[item->first_extent + j];
      if (!complete && e->offset < first_unknown) {
        first_unknown = e->offset;
      }
      if (complete && e->offset + e->length > last_known) {
        last_known = e->offset + e->length;
      }
    }
  }
  return first_unknown < last_known ? first_unknown : last_known;
}

static inline uint64_t heic_first_unverified_end(const HeicInfo *info,
                                                 const HeicDecodeProgress *progress) {
  uint64_t first = UINT64_MAX, end = info->file_extent;
  for (uint32_t i = 0; i < info->item_count; i++) {
    const HeicItem *item = &info->items[i];
    if (item->type != HEIC_FOURCC('h','v','c','1')
        || (progress->complete[i / 8] & (1U << (i % 8)))) {
      continue;
    }
    uint64_t start = UINT64_MAX, last = 0;
    for (uint32_t j = 0; j < item->extent_count; j++) {
      const HeicExtent *extent = &info->extents[item->first_extent + j];
      if (extent->offset < start) {
        start = extent->offset;
      }
      if (extent->offset + extent->length > last) {
        last = extent->offset + extent->length;
      }
    }
    if (start < first) {
      first = start;
      end = last;
    }
  }
  return end;
}

// Metadata stays in the initial run; subsequent runs can occur in either disk
// order. Completed independent images support incremental prefix extension.
// A single-NAL image-item length supplies an anchor, not an acceptance test.
// Every whole-file proposal still passes the full parser and strict decoder.
static inline HeicParseResult heic_search_fragments(HeicFragmentSearch *saved,
    uint64_t header, uint32_t blocksize, uint64_t image_size, uint64_t maximum,
    HeicPhysicalRead read, void *context, const HeicDecodeLimits *limits,
    uint8_t **recovered) {
  return heic_search_fragments_adopt(saved, header, blocksize, image_size, maximum,
      read, context, limits, recovered, NULL, NULL);
}

// Commit a mapping only after its owner adopts it. Refused speculative runs
// must not move the search beyond the actual candidate's retained prefix.
static inline HeicParseResult heic_search_fragments_adopt(HeicFragmentSearch *saved,
    uint64_t header, uint32_t blocksize, uint64_t image_size, uint64_t maximum,
    HeicPhysicalRead read, void *context, const HeicDecodeLimits *limits,
    uint8_t **recovered, HeicFragmentAdopt adopt, void *adoption_context) {
  *recovered = NULL;
  if (!saved || !read || !limits || blocksize < 16 || image_size > INT64_MAX
      || !image_size || header > (image_size - 1) / blocksize
      || !maximum || maximum > HEIC_MAX_TOTAL_BYTES || maximum > SIZE_MAX) {
    return HEIC_PARSE_LIMIT;
  }
  uint64_t capacity = image_size - header * blocksize;
  if (capacity > maximum) {
    capacity = maximum;
  }
  if (capacity > HEIC_MAX_METADATA_BYTES) {
    capacity = HEIC_MAX_METADATA_BYTES;
  }
  uint8_t *metadata = malloc((size_t)capacity);
  if (!metadata) {
    return HEIC_PARSE_LIMIT;
  }
  HeicInfo info;
  uint64_t length = capacity < blocksize ? capacity : blocksize;
  HeicParseResult result = HEIC_PARSE_PARTIAL;
  for (;;) {
    if (limits->stop && limits->stop(limits->context)) {
      result = HEIC_PARSE_INTERRUPTED;
      break;
    }
    if (!read(context, header * blocksize, length, metadata)) {
      break;
    }
    result = heic_parse_metadata(metadata, length, maximum, &info);
    if (result != HEIC_PARSE_PARTIAL || length == capacity) {
      break;
    }
    // Declared file extent includes payloads that may not yet be placed.
    // Read only the next missing metadata header/body, not a covered neighbor.
    if (info.required_input <= length || info.required_input > capacity) {
      break;
    }
    length = info.required_input;
  }
  if (result != HEIC_PARSE_COMPLETE) {
    free(metadata);
    return result;
  }
  uint8_t digest[32];
  unsigned int digest_length = 0;
  if (info.metadata_end > length || info.metadata_end > HEIC_MAX_METADATA_BYTES
      || !EVP_Digest(metadata, (size_t)info.metadata_end, digest, &digest_length,
                     EVP_sha256(), NULL) || digest_length != sizeof(digest)) {
    free(metadata);
    return HEIC_PARSE_LIMIT;
  }
  free(metadata);
  if (!heic_search_sane(saved) || saved->header != header || saved->blocksize != blocksize
      || saved->image_size != image_size || saved->maximum != maximum
      || saved->file_extent != info.file_extent || saved->metadata_end != info.metadata_end
      || memcmp(saved->metadata_digest, digest, sizeof(digest))) {
    HeicFragmentSearch initial = {0};
    initial.version = HEIC_SEARCH_VERSION;
    initial.header = header;
    initial.blocksize = blocksize;
    initial.image_size = image_size;
    initial.maximum = maximum;
    initial.file_extent = info.file_extent;
    initial.metadata_end = info.metadata_end;
    initial.next_item = info.item_count;
    initial.run_count = 1;
    initial.runs[0] = (HeicRun){0, header};
    initial.prefix_length = info.metadata_end;
    initial.repair_end = info.file_extent;
    memcpy(initial.metadata_digest, digest, sizeof(digest));
    heic_progress_prepare(&initial.progress);
    if (!heic_search_sane(&initial)
        || (adopt && adopt(adoption_context, &initial, NULL) != HEIC_ADOPT_ACCEPTED)) {
      return HEIC_PARSE_LIMIT;
    }
    *saved = initial;
  }
  else if (adopt && adopt(adoption_context, saved, NULL) != HEIC_ADOPT_ACCEPTED) {
    return HEIC_PARSE_LIMIT;
  }
  uint8_t *trial = malloc((size_t)saved->file_extent);
  if (!trial) {
    return HEIC_PARSE_LIMIT;
  }
  result = HEIC_PARSE_PARTIAL;
  uint64_t image_blocks = (image_size - 1) / blocksize + 1;
  if (!saved->base_checked) {
    if (heic_search_base_read(saved, read, context, saved->file_extent, trial)) {
      result = heic_decode_items(trial, saved->file_extent, &info, &saved->progress, limits, true);
      if (result == HEIC_PARSE_INTERRUPTED || result == HEIC_PARSE_LIMIT) {
        free(trial);
        return result;
      }
      uint64_t prefix = heic_decoded_prefix(&info, &saved->progress);
      if (prefix > saved->prefix_length) {
        HeicFragmentSearch proposal = *saved;
        proposal.prefix_length = prefix;
        if (adopt && adopt(adoption_context, &proposal, NULL) != HEIC_ADOPT_ACCEPTED) {
          free(trial);
          return HEIC_PARSE_LIMIT;
        }
        saved->prefix_length = prefix;
      }
      saved->repair_end = heic_first_unverified_end(&info, &saved->progress);
    }
    saved->base_checked = true;
    result = HEIC_PARSE_PARTIAL;
  }
  while (saved->active || saved->next_item || saved->local_cursor < 2 * HEIC_SEARCH_LOCAL_DISTANCE) {
    if (limits->stop && limits->stop(limits->context)) {
      result = HEIC_PARSE_INTERRUPTED;
      break;
    }
    if (saved->trials == HEIC_SEARCH_TRIALS) {
      result = HEIC_PARSE_LIMIT;
      break;
    }
    if (!saved->active && !saved->next_item) {
      // A break inside the final coded item has no later NAL-start anchor.
      // Try nearby physical displacements, still requiring strict decoding.
      uint64_t low = (saved->prefix_length - 1) / blocksize + 1;
      uint64_t logical = (saved->repair_end - 1) / blocksize;
      if (logical < low) {
        break;
      }
      uint64_t base;
      if (!heic_search_actual(saved, logical, false, &base)) {
        break;
      }
      uint64_t distance = saved->local_cursor / 2 + 1;
      bool backwards = (saved->local_cursor++ & 1) != 0;
      if ((backwards && base < distance) || (!backwards && distance > UINT64_MAX - base)) {
        continue;
      }
      uint64_t anchor = backwards ? base - distance : base + distance;
      if (anchor >= image_blocks) {
        continue;
      }
      int64_t delta = (int64_t)anchor - (int64_t)logical;
      for (uint32_t i = 0; i < saved->displacement_count; i++) {
        if (saved->displacements[i].delta == delta
            && low <= saved->displacements[i].maximum_split) {
          low = saved->displacements[i].maximum_split + 1;
        }
      }
      if (anchor < logical && low < logical - anchor) {
        low = logical - anchor;
      }
      if (low > logical) {
        continue;
      }
      saved->anchor = anchor;
      saved->logical = logical;
      saved->split = logical;
      saved->lower_split = low;
      saved->active = true;
    }
    if (!saved->active) {
      const HeicItem *item = &info.items[saved->next_item - 1];
      if (item->type != HEIC_FOURCC('h','v','c','1') || item->extent_count != 1
          || item->bytes < item->nal_length_size + 2U || !item->nal_length_size
          || saved->next_block == image_blocks) {
        saved->next_item--;
        saved->next_block = 0;
        continue;
      }
      uint64_t offset = info.extents[item->first_extent].offset;
      uint64_t logical = offset / blocksize;
      uint64_t low = (saved->prefix_length - 1) / blocksize + 1;
      if (logical < low) {
        saved->next_item--;
        saved->next_block = 0;
        continue;
      }
      uint64_t anchor = saved->next_block++;
      uint64_t actual = anchor * blocksize + offset % blocksize;
      uint8_t bytes[6];
      uint8_t need = item->nal_length_size + 2;
      if (actual > image_size || need > image_size - actual
          || !read(context, actual, need, bytes)) {
        continue;
      }
      HeicCursor c = {bytes, 0, need, false};
      uint64_t nal_size = heic_uint(&c, item->nal_length_size);
      uint8_t type = (bytes[item->nal_length_size] >> 1) & 63;
      uint64_t previous = UINT64_MAX;
      heic_search_actual(saved, logical, false, &previous);
      if (nal_size != item->bytes - item->nal_length_size
          || (type != 19 && type != 20)
          || heic_nal_header(bytes + item->nal_length_size, nal_size, -1)
                != HEIC_PARSE_COMPLETE || anchor == previous) {
        continue;
      }
      int64_t delta = (int64_t)anchor - (int64_t)logical;
      for (uint32_t i = 0; i < saved->displacement_count; i++) {
        if (saved->displacements[i].delta == delta
            && low <= saved->displacements[i].maximum_split) {
          low = saved->displacements[i].maximum_split + 1;
        }
      }
      if (anchor < logical && low < logical - anchor) {
        low = logical - anchor;
      }
      if (low > logical) {
        continue;
      }
      saved->active = true;
      saved->anchor = anchor;
      saved->logical = logical;
      uint64_t upper = (saved->repair_end - 1) / blocksize;
      saved->split = logical < upper ? logical : upper;
      saved->lower_split = low;
      if (saved->split < low) {
        saved->active = false;
        continue;
      }
    }
    HeicInfo checked;
    bool loaded = heic_search_read(saved, read, context, trial);
    HeicParseResult checked_result = loaded
        ? heic_validate(trial, saved->file_extent, maximum, &checked, &saved->progress, limits)
        : HEIC_PARSE_PARTIAL;
    if (checked_result == HEIC_PARSE_INTERRUPTED
        || (limits->stop && limits->stop(limits->context))) {
      result = HEIC_PARSE_INTERRUPTED;
      break;
    }
    // A resource refusal is not evidence against this mapping. In particular
    // a transient allocation failure must not consume or cache its rejection.
    if (checked_result == HEIC_PARSE_LIMIT) {
      result = HEIC_PARSE_LIMIT;
      break;
    }
    saved->trials++;
    if (checked_result == HEIC_PARSE_COMPLETE && checked.payload_decoded
        && checked.file_extent == saved->file_extent) {
      HeicFragmentSearch proposal = *saved;
      proposal.complete = true;
      HeicAdoptResult adopted = adopt ? adopt(adoption_context, &proposal, trial)
                                     : HEIC_ADOPT_ACCEPTED;
      if (adopted == HEIC_ADOPT_RETRY) {
        saved->trials--;
        result = HEIC_PARSE_LIMIT;
        break;
      }
      if (adopted == HEIC_ADOPT_ACCEPTED) {
        *saved = proposal;
        *recovered = trial;
        return HEIC_PARSE_COMPLETE;
      }
    }
    saved->complete = false;
    if (loaded) {
      HeicParseResult prefix_result = heic_decode_items(trial, saved->file_extent,
          &info, &saved->progress, limits, true);
      if (prefix_result == HEIC_PARSE_INTERRUPTED || prefix_result == HEIC_PARSE_LIMIT) {
        saved->trials--;
        result = prefix_result;
        break;
      }
      uint64_t prefix = heic_decoded_prefix(&info, &saved->progress);
      if (prefix > saved->prefix_length && prefix > saved->split * blocksize) {
        uint32_t keep = 0;
        while (keep < saved->run_count && saved->runs[keep].logical < saved->split) {
          keep++;
        }
        if (keep == HEIC_SEARCH_RUNS) {
          result = HEIC_PARSE_LIMIT;
          break;
        }
        HeicFragmentSearch proposal = *saved;
        proposal.runs[keep] = (HeicRun){saved->split,
            saved->anchor - (saved->logical - saved->split)};
        proposal.run_count = keep + 1;
        proposal.prefix_length = prefix;
        proposal.repair_end = heic_first_unverified_end(&info, &saved->progress);
        proposal.active = false;
        proposal.next_item = info.item_count;
        proposal.next_block = 0;
        proposal.displacement_count = 0;
        proposal.local_cursor = 0;
        HeicAdoptResult adopted = adopt ? adopt(adoption_context, &proposal, NULL)
                                       : HEIC_ADOPT_ACCEPTED;
        if (adopted == HEIC_ADOPT_RETRY) {
          saved->trials--;
          result = HEIC_PARSE_LIMIT;
          break;
        }
        if (adopted == HEIC_ADOPT_ACCEPTED) {
          *saved = proposal;
          continue;
        }
      }
    }
    if (saved->split > saved->lower_split) {
      saved->split--;
      continue;
    }
    if (!saved->next_item) {
      saved->active = false;
      continue;
    }
    int64_t delta = (int64_t)saved->anchor - (int64_t)saved->logical;
    uint32_t index = 0;
    while (index < saved->displacement_count && saved->displacements[index].delta != delta) {
      index++;
    }
    if (index == HEIC_SEARCH_DISPLACEMENTS) {
      result = HEIC_PARSE_LIMIT;
      break;
    }
    if (index == saved->displacement_count) {
      saved->displacement_count++;
    }
    saved->displacements[index] = (HeicDisplacement){delta, saved->logical};
    saved->active = false;
  }
  free(trial);
  return result;
}

#if defined(SCALPEL_H)

#define HEIC_CARVE_STATE_VERSION UINT64_C(0x4845494353544103)
typedef struct HeicCarveState {
  uint64_t version;
  HeicDecodeProgress decoded;
  HeicFragmentSearch search;
} HeicCarveState;
typedef struct HeicNativeRead {
  uint64_t header;
  uint32_t count;
  HeicExtent retained[HEIC_SEARCH_RUNS];
} HeicNativeRead;
typedef struct HeicNativeAdoption {
  CarveInfo *candidate;
  HeicNativeRead *reader;
} HeicNativeAdoption;
// Full-file trial buffers are outside codec accounting. Admit at most two
// native searches, including publication, independently of decoder admission.
static atomic_uint heic_search_active = 0;

static inline char *heic_header_discovery(char *base, uint64_t offset,
    uint64_t remaining, char **matchpos, uint32_t *matchlen, uint32_t blocksize);
static inline void heic_file_validate(char *data, uint64_t length, bool *validates,
    uint64_t *validates_to, bool *promising, uint32_t needleidx,
    uint32_t blocksize, void *carvehashkey);
static inline bool heic_serialize_carve_state(void **state, FILE *fp, StateSerialization mode);
static inline void *heic_clone_carve_state(const void *state);
static inline void heic_free_carve_state(void **state);
static inline size_t heic_sizeof_carve_state(const void *state);
static inline bool heic_carve_state_sane(const HeicCarveState *state);
static inline void heic_carve_state_prepare(HeicCarveState *state);
static inline int heic_reassembly_stop(void *context);
static inline bool heic_native_read(void *context, uint64_t offset, uint64_t size, uint8_t *data);
static inline void heic_retained_ranges(CarveInfo *candidate, HeicNativeRead *reader);
static inline bool heic_mapping_eligible(const CarveInfo *candidate,
    const HeicFragmentSearch *search, bool proposed, uint64_t length);
static inline HeicAdoptResult heic_materialize(CarveInfo *candidate, HeicNativeRead *reader,
                                    const HeicFragmentSearch *search, const uint8_t *data);
static inline HeicAdoptResult heic_native_adopt(void *context, const HeicFragmentSearch *search,
                                     const uint8_t *data);
static inline void heic_reassembly(ThreadWork *work, CarveInfo **candidate,
                                    uuid_string_t uuidp, uuid_string_t uuidc);

// Search the complete ftyp brand list, not a filename or one encoder's layout.
// Header alignment remains the backend's decision, including opt-in -E.
static inline char *heic_header_discovery(char *base, uint64_t offset,
    uint64_t remaining, char **matchpos, uint32_t *matchlen, uint32_t blocksize) {
  (void)blocksize;
  if (!base || !matchpos || !matchlen) {
    return NULL;
  }
  *matchpos = NULL;
  *matchlen = 0;
  if (offset > SIZE_MAX || remaining > SIZE_MAX - offset) {
    return NULL;
  }
  const uint8_t *search = (const uint8_t *)base + offset;
  while (remaining >= 16) {
    const uint8_t *type = memchr(search + 4, 'f', (size_t)(remaining - 4));
    if (!type) {
      break;
    }
    const uint8_t *start = type - 4;
    remaining -= (uint64_t)(start - search);
    if (remaining >= 16 && memcmp(type, "ftyp", 4) == 0) {
      HeicCursor c = {start, 0, remaining, false};
      uint64_t size = heic_uint(&c, 4);
      heic_uint(&c, 4);
      if (size == 1) {
        size = heic_uint(&c, 8);
      }
      if (!c.bad && size >= c.pos + 8 && size <= remaining
          && size - c.pos <= HEIC_MAX_STRING && (size - c.pos) % 4 == 0) {
        const uint64_t payload = c.pos;
        c.end = size;
        bool recognized = false;
        while (c.pos < c.end) {
          const uint64_t position = c.pos;
          uint32_t brand = (uint32_t)heic_uint(&c, 4);
          if (position != payload + 4) {
            recognized |= brand == HEIC_FOURCC('h','e','i','c')
                || brand == HEIC_FOURCC('h','e','i','x');
          }
        }
        if (recognized) {
          *matchpos = (char *)start;
          *matchlen = (uint32_t)size;
          return NULL;
        }
      }
    }
    search = start + 1;
    remaining--;
  }
  return NULL;
}

// Only full structural checks plus strict decoding can validate an output.
// The usual carve-state API stores byte-bound completed-item evidence, never
// decoder pointers, thread state, or partially decoded images.
static inline void heic_file_validate(char *data, uint64_t length, bool *validates,
    uint64_t *validates_to, bool *promising, uint32_t needleidx,
    uint32_t blocksize, void *carvehashkey) {
  *validates = false;
  *validates_to = 0;
  *promising = false;
  HeicInfo info;
  HeicCarveState local = {0};
  HeicCarveState *saved = carvehashkey ? carve_get_state(carvehashkey) : NULL;
  HeicCarveState *state = saved ? saved : &local;
  heic_carve_state_prepare(state);
  HeicDecodeProgress *progress = &state->decoded;
  HeicParseResult result = heic_validate((const uint8_t *)data, length,
      scalpel_state.search_specs[needleidx].MAXIMUMSIZE, &info, progress, NULL);
  if (info.header_valid && heic_progress_sane(progress) && carvehashkey) {
    carve_put_state(carvehashkey, state);
  }
  if (result == HEIC_PARSE_COMPLETE && info.payload_decoded && info.file_extent) {
    *validates = true;
    *validates_to = info.file_extent - 1;
  }
  else if (info.header_valid && length) {
    *promising = true;
    uint64_t keep = length < blocksize ? length : blocksize;
    if (info.structural_complete && heic_progress_sane(progress)) {
      keep = info.file_extent;
      for (uint32_t i = 0; i < info.item_count; i++) {
        const HeicItem *item = &info.items[i];
        if (item->type != HEIC_FOURCC('h','v','c','1')) {
          continue;
        }
        uint8_t digest[32];
        if (heic_item_digest((const uint8_t *)data, length, &info, item, digest)
            && heic_progress_matches(progress, i, digest)) {
          continue;
        }
        for (uint32_t e = 0; e < item->extent_count; e++) {
          uint64_t start = info.extents[item->first_extent + e].offset;
          if (start < keep) {
            keep = start;
          }
        }
      }
    }
    *validates_to = keep ? keep - 1 : 0;
  }
  free(saved);
}

static inline bool heic_carve_state_sane(const HeicCarveState *state) {
  return state && state->version == HEIC_CARVE_STATE_VERSION
      && heic_progress_sane(&state->decoded)
      && (!state->search.version || heic_search_sane(&state->search));
}

static inline void heic_carve_state_prepare(HeicCarveState *state) {
  if (!heic_carve_state_sane(state)) {
    memset(state, 0, sizeof(*state));
    state->version = HEIC_CARVE_STATE_VERSION;
    heic_progress_prepare(&state->decoded);
  }
}

// Unwind the codec before calling the backend checkpoint routine. No codec
// callback may transfer or free the candidate while decode frames are live.
static inline int heic_reassembly_stop(void *context) {
  (void)context;
  return atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire);
}

static inline bool heic_native_read(void *context, uint64_t offset, uint64_t size, uint8_t *data) {
  const HeicNativeRead *reader = context;
  const uint64_t image_size = filemirror_filesize(scalpel_state.filemirror);
  const uint32_t blocksize = scalpel_state.blocksize;
  if (!blocksize || !size || size > SIZE_MAX || offset >= image_size || size > image_size - offset) {
    return false;
  }
  const uint64_t first = offset / blocksize;
  const uint64_t last = (offset + size - 1) / blocksize;
  for (uint64_t block = first; block <= last; block++) {
    // Previously retained work can survive shadow coverage; a new placement
    // cannot borrow covered blocks, nor bypass the active carve window.
    bool retained = false;
    for (uint32_t i = 0; i < reader->count; i++) {
      if (block >= reader->retained[i].offset
          && block - reader->retained[i].offset < reader->retained[i].length) {
        retained = true;
        break;
      }
    }
    if (block > INT64_MAX || filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)block) < 0
        || (!retained && filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)block))) {
      return false;
    }
  }
  uint64_t available = 0;
  const char *bytes = filemirror_physical_view(scalpel_state.filemirror, offset, size, &available);
  if (!bytes || available != size) {
    return false;
  }
  if (data) {
    memcpy(data, bytes, (size_t)size);
  }
  return true;
}

static inline void heic_retained_ranges(CarveInfo *candidate, HeicNativeRead *reader) {
  uint64_t count = blockvector_get_num_blocks(candidate->b);
  uint64_t length = blockvector_get_data_length(candidate->b);
  uint64_t blocks = length ? (length - 1) / scalpel_state.blocksize + 1 : 0;
  if (count > blocks) {
    count = blocks;
  }
  reader->count = 0;
  for (uint64_t i = 0; i < count; i++) {
    int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    if (actual < 0) {
      continue;
    }
    if (reader->count) {
      HeicExtent *last = &reader->retained[reader->count - 1];
      if (last->offset + last->length == (uint64_t)actual) {
        last->length++;
        continue;
      }
    }
    if (reader->count == HEIC_SEARCH_RUNS) {
      break;
    }
    reader->retained[reader->count++] = (HeicExtent){(uint64_t)actual, 1};
  }
}

// Shadow coverage protects an existing logical/physical placement, not a pool
// of covered blocks that may be moved elsewhere in the reconstructed file.
static inline bool heic_mapping_eligible(const CarveInfo *candidate,
    const HeicFragmentSearch *search, bool proposed, uint64_t length) {
  if (!length || search->blocksize != scalpel_state.blocksize) {
    return false;
  }
  uint64_t retained_length = blockvector_get_data_length(candidate->b);
  uint64_t retained_blocks = retained_length
      ? (retained_length - 1) / search->blocksize + 1 : 0;
  if (retained_blocks > blockvector_get_num_blocks(candidate->b)) {
    retained_blocks = blockvector_get_num_blocks(candidate->b);
  }
  uint64_t count = (length - 1) / search->blocksize + 1;
  for (uint64_t i = 0; i < count; i++) {
    uint64_t actual;
    if (!heic_search_actual(search, i, proposed, &actual) || actual > INT64_MAX
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) < 0
        || (filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)
            && (i >= retained_blocks
                || blockvector_get_actual_blocknumber(candidate->b, i) != (int64_t)actual))) {
      return false;
    }
  }
  return true;
}

static inline HeicAdoptResult heic_materialize(CarveInfo *candidate, HeicNativeRead *reader,
                                    const HeicFragmentSearch *search, const uint8_t *data) {
  bool proposed = data != NULL;
  uint64_t length = proposed ? search->file_extent : search->prefix_length;
  if (!heic_search_sane(search) || (proposed && !search->complete)
      || !heic_mapping_eligible(candidate, search, proposed, length)
      || !(proposed ? heic_search_read(search, heic_native_read, reader, NULL)
                   : heic_search_base_read(search, heic_native_read, reader, length, NULL))) {
    return HEIC_ADOPT_REJECTED;
  }
  uint8_t *prefix = NULL;
  if (!proposed) {
    prefix = malloc((size_t)length);
    if (!prefix) {
      return HEIC_ADOPT_RETRY;
    }
    if (!heic_search_base_read(search, heic_native_read, reader, length, prefix)) {
      free(prefix);
      return HEIC_ADOPT_REJECTED;
    }
    data = prefix;
  }
  uint64_t count = (length - 1) / search->blocksize + 1;
  // All mappings and eligibility were checked before changing the candidate.
  BlockVector *proposal = NULL;
  clone_blockvector(candidate->b, &proposal, true);
  resize_blockvector(proposal, count);
  for (uint64_t i = 0; i < count; i++) {
    uint64_t actual;
    if (!heic_search_actual(search, i, proposed, &actual)) {
      free_blockvector(&proposal);
      free(prefix);
      return HEIC_ADOPT_REJECTED;
    }
    int64_t apparent = filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual);
    if (apparent < 0) {
      free_blockvector(&proposal);
      free(prefix);
      return HEIC_ADOPT_REJECTED;
    }
    blockvector_set_apparent_blocknumber(proposal, i, apparent);
  }
  inflate_blockvector(proposal);
  blockvector_set_data_length(proposal, length);
  for (uint64_t i = 0; i < count; i++) {
    uint64_t actual;
    if (!heic_search_actual(search, i, proposed, &actual)) {
      free_blockvector(&proposal);
      free(prefix);
      return HEIC_ADOPT_REJECTED;
    }
    if (blockvector_get_actual_blocknumber(proposal, i) != (int64_t)actual) {
      free_blockvector(&proposal);
      free(prefix);
      return HEIC_ADOPT_REJECTED;
    }
  }
  if (!heic_mapping_eligible(candidate, search, proposed, length)
      || !(proposed ? heic_search_read(search, heic_native_read, reader, NULL)
                 : heic_search_base_read(search, heic_native_read, reader, length, NULL))
      || memcmp(blockvector_get_data_pointer(proposal), data, (size_t)length)) {
    free_blockvector(&proposal);
    free(prefix);
    return HEIC_ADOPT_REJECTED;
  }
  free_blockvector(&candidate->b);
  candidate->b = proposal;
  free(prefix);
  heic_retained_ranges(candidate, reader);
  return HEIC_ADOPT_ACCEPTED;
}

static inline HeicAdoptResult heic_native_adopt(void *context, const HeicFragmentSearch *search,
                                     const uint8_t *data) {
  HeicNativeAdoption *owner = context;
  CarveInfo *candidate = owner->candidate;
  if (!data && heic_search_sane(search)
      && blockvector_get_data_length(candidate->b) >= search->prefix_length) {
    // Do not shorten an already retained candidate merely to rematerialize
    // its identical prefix. New mappings still require the full transaction.
    uint64_t count = (search->prefix_length - 1) / search->blocksize + 1;
    bool same = count <= blockvector_get_num_blocks(candidate->b);
    for (uint64_t i = 0; same && i < count; i++) {
      uint64_t actual;
      same = heic_search_actual(search, i, false, &actual)
          && blockvector_get_actual_blocknumber(candidate->b, i) == (int64_t)actual;
    }
    if (same && heic_mapping_eligible(candidate, search, false, search->prefix_length)) {
      return HEIC_ADOPT_ACCEPTED;
    }
  }
  HeicAdoptResult result = heic_materialize(candidate, owner->reader, search, data);
  if (result != HEIC_ADOPT_ACCEPTED) {
    return result;
  }
  candidate->flavor = PROMISING;
  candidate->chopped = data == NULL;
  return HEIC_ADOPT_ACCEPTED;
}

static inline void heic_reassembly(ThreadWork *work, CarveInfo **candidate,
                                    uuid_string_t uuidp, uuid_string_t uuidc) {
  if (!candidate || !*candidate || !(*candidate)->b) {
    return;
  }
  // Wait before format-triggered inflation, and yield the unchanged candidate
  // if checkpointing starts while another search holds the admission slot.
  for (;;) {
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      return;
    }
    if (heic_reassembly_stop(NULL)) {
      if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
        return;
      }
      continue;
    }
    unsigned int active = atomic_load_explicit(&heic_search_active, memory_order_relaxed);
    if (active < 2 && atomic_compare_exchange_weak_explicit(&heic_search_active,
          &active, active + 1, memory_order_acquire, memory_order_relaxed)) {
      break;
    }
    struct timespec delay = {0, 10000000};
    nanosleep(&delay, NULL);
  }
  inflate_blockvector((*candidate)->b);
  if (!blockvector_get_num_blocks((*candidate)->b)
      || blockvector_get_actual_blocknumber((*candidate)->b, 0) < 0) {
    destroy_candidate(candidate);
    atomic_fetch_sub_explicit(&heic_search_active, 1, memory_order_release);
    return;
  }
  HeicNativeRead reader = {.header = (uint64_t)blockvector_get_actual_blocknumber((*candidate)->b, 0)};
  heic_retained_ranges(*candidate, &reader);
  HeicCarveState *state = carve_get_state((*candidate)->carvehashkey);
  if (!state) {
    state = calloc(1, sizeof(*state));
    check_memory_allocation(state, __LINE__, __FILE__, "HEIC reassembly state");
  }
  heic_carve_state_prepare(state);
  HeicDecodeLimits limits = {HEIC_DECODE_MEMORY, HEIC_DECODE_WORK, heic_reassembly_stop, NULL};
  HeicNativeAdoption adoption = {*candidate, &reader};
  bool yielded = false;
  uint8_t *recovered = NULL;
  for (;;) {
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      break;
    }
    HeicParseResult result = heic_search_fragments_adopt(&state->search, reader.header,
        scalpel_state.blocksize, filemirror_filesize(scalpel_state.filemirror),
        scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE,
        heic_native_read, &reader, &limits, &recovered, heic_native_adopt, &adoption);
    carve_put_state((*candidate)->carvehashkey, state);
    if (result == HEIC_PARSE_INTERRUPTED) {
      yielded = reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc);
      if (!yielded) {
        continue;
      }
      break;
    }
    bool complete = result == HEIC_PARSE_COMPLETE;
    uint64_t validates_to = 0;
    if (complete && reassembly_check_validation(work->id, *candidate,
          &validates_to, uuidp, uuidc)) {
      (*candidate)->chopped = false;
      write_candidate(candidate, false);
      break;
    }
    // Failed eligibility leaves the original mapped prefix intact.
    (*candidate)->flavor = PROMISING;
    (*candidate)->chopped = !complete;
    if (scalpel_state.write_promising) {
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
    break;
  }
  (void)yielded;
  free(recovered);
  heic_free_carve_state((void **)&state);
  atomic_fetch_sub_explicit(&heic_search_active, 1, memory_order_release);
}

static inline bool heic_serialize_carve_state(void **state, FILE *fp, StateSerialization mode) {
  if (!state || !fp) {
    return false;
  }
  if (mode == SERIALIZE) {
    return heic_carve_state_sane(*state)
        && fwrite(*state, sizeof(HeicCarveState), 1, fp) == 1;
  }
  HeicCarveState saved;
  if (fread(&saved, sizeof(saved), 1, fp) != 1 || !heic_carve_state_sane(&saved)) {
    return false;
  }
  *state = heic_clone_carve_state(&saved);
  return true;
}

static inline void *heic_clone_carve_state(const void *state) {
  if (!state) {
    return NULL;
  }
  HeicCarveState *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "HEIC progress clone");
  memcpy(copy, state, sizeof(*copy));
  return copy;
}

static inline void heic_free_carve_state(void **state) {
  if (state) {
    free(*state);
    *state = NULL;
  }
}

static inline size_t heic_sizeof_carve_state(const void *state) {
  return state ? sizeof(HeicCarveState) : 0;
}

#endif
#endif
#endif
