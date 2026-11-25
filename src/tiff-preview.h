#ifndef TIFF_PREVIEW_ISOLATION_H
#define TIFF_PREVIEW_ISOLATION_H

// Private, transient prerequisite, not a checkpoint record or a new backend API.
// Zero-initialize, open, use score for raw_pair/raw_score/raw_adopt, then close.
// Do not copy this self-referential object or call raw_search on its IO (which
// would construct a context without coverage_owner). Appending additional
// speculative runs must reuse this shadow and its original coverage_owner,
// never open a nested preview that promotes the shadow to coverage owner.
// The real owner and its
// validated state must remain exclusively owned and immutable until close.
// Coverage/visibility may change: the original status callback is queried live.
typedef struct TiffPreview {
  TiffRawCandidate shadow;
  TiffRawState state;
  TiffRawIO io;
  TiffRawContext score;
} TiffPreview;

static inline void tiff_preview_close(TiffPreview *p);
static inline TiffRawResult tiff_preview_open(TiffPreview *p, const TiffRawIO *io,
    const TiffRawState *state, uint64_t budget);

static inline void tiff_preview_close(TiffPreview *p) {
  free(p->shadow.map);
  free(p->shadow.data);
  memset(p, 0, sizeof(*p));
}

static inline TiffRawResult tiff_preview_open(TiffPreview *p, const TiffRawIO *io,
    const TiffRawState *state, uint64_t budget) {
  if (p->shadow.data || p->shadow.map || !io || !state || !io->candidate
      || !io->read || !io->status || io->blocksize < 64) {
    return TIFF_RAW_STALE;
  }
  const TiffRawCandidate *owner = io->candidate;
  if (!owner->data || !owner->map || !owner->length
      || owner->length > TIFF_RAW_MAX_BYTES || owner->length > io->maximum
      || owner->count != tiff_raw_blocks(owner->length, io->blocksize)
      || owner->count > SIZE_MAX / sizeof(*owner->map)) {
    return TIFF_RAW_STALE;
  }
  p->state = *state;
  // Explicit capability allowlist: never inherit an adoption/publication hook.
  p->io = (TiffRawIO){.read = io->read, .status = io->status, .stop = io->stop,
      .context = io->context, .image_size = io->image_size, .maximum = io->maximum,
      .blocksize = io->blocksize, .candidate = &p->shadow, .adopt = NULL};
  memcpy(p->io.image_id, io->image_id, sizeof(p->io.image_id));
  p->score = (TiffRawContext){.io = &p->io, .state = &p->state,
      .coverage_owner = owner, .remaining = budget};
  if (!tiff_raw_tick(&p->score)) {
    tiff_preview_close(p);
    return TIFF_RAW_PAUSED;
  }
  p->shadow.length = owner->length;
  p->shadow.count = owner->count;
  p->shadow.data = malloc((size_t)owner->length);
  p->shadow.map = malloc((size_t)owner->count * sizeof(*owner->map));
  if (!p->shadow.data || !p->shadow.map) {
    tiff_preview_close(p);
    return TIFF_RAW_RETRY;
  }
  for (uint64_t at = 0; at < owner->length;) {
    if (!tiff_raw_tick(&p->score)) {
      tiff_preview_close(p);
      return TIFF_RAW_PAUSED;
    }
    uint64_t n = owner->length - at;
    if (n > 4096) {
      n = 4096;
    }
    memcpy(p->shadow.data + at, owner->data + at, (size_t)n);
    at += n;
  }
  for (uint64_t at = 0; at < owner->count; at++) {
    if (!(at % 64) && !tiff_raw_tick(&p->score)) {
      tiff_preview_close(p);
      return TIFF_RAW_PAUSED;
    }
    p->shadow.map[at] = owner->map[at];
  }
  return TIFF_RAW_PARTIAL;
}

#endif
