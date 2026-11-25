// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors. See LICENSE.md and README.md for licensing information.
#include <libde265/scalpel-guard.h>
#if DE265_SCALPEL_GUARD_VERSION != 2u
#error "HEIC requires guarded decoder version 2"
#endif

int main(void) {
  if (de265_guard_version() != DE265_SCALPEL_GUARD_VERSION) {
    return 1;
  }
  de265_guard *small = de265_guard_begin(1024, 1048576, 1048576, 1, 0, 0);
  if (!small) {
    return 2;
  }
  de265_decoder_context *decoder = de265_guard_new_decoder(small);
  if (decoder) {
    de265_free_decoder(decoder);
    de265_guard_end(small);
    return 3;
  }
  if (de265_guard_end(small) != DE265_GUARD_LIMIT) {
    return 4;
  }
  de265_guard *job = de265_guard_begin(134217728, 1048576, 1048576, 1, 0, 0);
  if (!job) {
    return 5;
  }
  decoder = de265_guard_new_decoder(job);
  if (!decoder) {
    de265_guard_end(job);
    return 6;
  }
  if (de265_free_decoder(decoder) != DE265_OK) {
    return 7;
  }
  return de265_guard_end(job) == DE265_GUARD_OK ? 0 : 8;
}
