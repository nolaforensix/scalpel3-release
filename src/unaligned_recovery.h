// SPDX-License-Identifier: GPL-3.0-only
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors. See LICENSE.md and AUTHORS.

// Included only by carve.c. Complete physical ranges have no fragmented state
// and never enter carvelist, promising_queue, or write_candidate().
static int unaligned_offset_compare(const void *left, const void *right);
static void unaligned_mkdir(const char *path, const char *parent);
static void unaligned_check_directory(const char *path);
static bool unaligned_type_label(const char *label);
static void unaligned_output_path(const SearchSpec *spec, uint64_t start,
                                   const char *label, char *path, bool create);
static bool unaligned_reuse(const SearchSpec *spec, uint64_t start,
                            char *path, char label[32], uint64_t *length);
static bool unaligned_checkpoint_boundary(time_t *last_checkpoint);
static bool unaligned_validate(uint32_t type, uint64_t start, const char *data,
                                uint64_t available, uint64_t *length,
                                uint32_t *identified_type, char label[32]);
static void recover_unaligned_files(void);


static int unaligned_offset_compare(const void *left, const void *right) {
  uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
  return (a > b) - (a < b);
}


static void unaligned_mkdir(const char *path, const char *parent) {
  struct stat st;
  if (mkdir(path, 0777) == 0) {
    if (!checkpoint_sync_directory(parent)) {
      handle_error(SCALPEL_ERROR_FILE_WRITE, (char *)parent, __LINE__, __FILE__);
    }
  }
  else if (errno != EEXIST || lstat(path, &st) || !S_ISDIR(st.st_mode)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, (char *)path, __LINE__, __FILE__);
  }
}


static void unaligned_check_directory(const char *path) {
  struct stat st;
  if (lstat(path, &st) == 0) {
    if (S_ISDIR(st.st_mode)) {
      return;
    }
  }
  else if (errno == ENOENT) {
    return;
  }
  handle_error(SCALPEL_ERROR_FILE_READ, (char *)path, __LINE__, __FILE__);
}


// Offset names identify distinct physical occurrences, including identical
// contents within a single block. The root does not change on checkpoint restore.
static bool unaligned_type_label(const char *label) {
  size_t length = strnlen(label, 32);
  if (!length || length >= 32) {
    return false;
  }
  for (size_t i = 0; i < length; i++) {
    if (!((label[i] >= 'a' && label[i] <= 'z')
          || (label[i] >= '0' && label[i] <= '9')
          || (i > 0 && label[i] == '-'))) {
      return false;
    }
  }
  return true;
}


static void unaligned_output_path(const SearchSpec *spec, uint64_t start,
                                   const char *label, char *path, bool create) {
  char root[PATH_MAX], directory[PATH_MAX];
  int n = snprintf(root, sizeof(root), "%s/UNALIGNED", scalpel_state.base_output_directory);
  if (n < 0 || (size_t)n >= sizeof(root)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Unaligned root pathname", __LINE__, __FILE__);
  }
  if (create) {
    unaligned_mkdir(root, scalpel_state.base_output_directory);
  }
  else {
    unaligned_check_directory(root);
  }
  n = snprintf(directory, sizeof(directory), "%s/%s", root, label);
  if (n < 0 || (size_t)n >= sizeof(directory)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Unaligned type pathname", __LINE__, __FILE__);
  }
  if (create) {
    unaligned_mkdir(directory, root);
  }
  else {
    unaligned_check_directory(directory);
  }
  // Preserve the validating type in renamed occurrences so replay can find
  // them without reparsing, even when several types recognize one offset.
  n = !strcmp(label, spec->FILETYPE)
      ? snprintf(path, PATH_MAX, "%s/offset-%020" PRIu64 ".%s", directory, start, label)
      : snprintf(path, PATH_MAX, "%s/offset-%020" PRIu64 "-%s.%s", directory, start, spec->FILETYPE, label);
  if (n < 0 || n >= PATH_MAX) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Unaligned file pathname", __LINE__, __FILE__);
  }
}


static bool unaligned_reuse(const SearchSpec *spec, uint64_t start,
                            char *path, char label[32], uint64_t *length) {
  snprintf(label, 32, "%s", spec->FILETYPE);
  unaligned_output_path(spec, start, label, path, false);
  if (filemirror_reuse_unaligned(scalpel_state.filemirror, start, spec->MAXIMUMSIZE, path, length)) {
    return true;
  }
  if (!spec->OUTPUTTYPEFUNC && !spec->CANDIDATEVALIDATOR) {
    return false;
  }
  char root[PATH_MAX];
  int n = snprintf(root, sizeof(root), "%s/UNALIGNED", scalpel_state.base_output_directory);
  if (n < 0 || n >= PATH_MAX) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Unaligned replay pathname", __LINE__, __FILE__);
  }
  DIR *directory = opendir(root);
  if (!directory && errno == ENOENT) {
    return false;
  }
  if (!directory) {
    handle_error(SCALPEL_ERROR_FILE_READ, root, __LINE__, __FILE__);
  }
  bool reused = false;
  struct dirent *entry;
  for (;;) {
    errno = 0;
    entry = readdir(directory);
    if (!entry) {
      if (errno) {
        handle_error(SCALPEL_ERROR_FILE_READ, root, __LINE__, __FILE__);
      }
      break;
    }
    if (!unaligned_type_label(entry->d_name) || !strcmp(entry->d_name, spec->FILETYPE)) {
      continue;
    }
    unaligned_output_path(spec, start, entry->d_name, path, false);
    if (filemirror_reuse_unaligned(scalpel_state.filemirror, start, spec->MAXIMUMSIZE, path, length)) {
      snprintf(label, 32, "%s", entry->d_name);
      reused = true;
      break;
    }
  }
  if (closedir(directory)) {
    handle_error(SCALPEL_ERROR_FILE_READ, root, __LINE__, __FILE__);
  }
  return reused;
}


// All parsing and publication are synchronous: a saved cursor cannot outrun
// its output. Progress requests here also save restartable state, not partials.
static bool unaligned_checkpoint_boundary(time_t *last_checkpoint) {
  bool exiting = atomic_load_explicit(&TAKE_CHECKPOINT_AND_EXIT, memory_order_acquire);
  unsigned long requested = atomic_load_explicit(&progress_checkpoint_requested, memory_order_acquire);
  bool progress = requested > atomic_load_explicit(&progress_checkpoint_completed, memory_order_acquire);
  bool periodic = atomic_exchange_explicit(&TAKE_PERIODIC_CHECKPOINT, false, memory_order_acq_rel);
  bool recovery = atomic_exchange_explicit(&TAKE_RECOVERY_CHECKPOINT, false, memory_order_acq_rel);
  time_t now = time(NULL);
  if (exiting || progress || periodic || recovery
      || (scalpel_state.checkpointing_interval > 0
          && now - *last_checkpoint >= scalpel_state.checkpointing_interval)) {
    save_checkpoint();
    *last_checkpoint = now;
    if (progress) {
      atomic_store_explicit(&progress_checkpoint_completed, requested, memory_order_release);
    }
    atomic_store_explicit(&TAKE_PROGRESS_CHECKPOINT,
                          atomic_load_explicit(&progress_checkpoint_requested, memory_order_acquire) > requested,
                          memory_order_release);
  }
  return !atomic_load_explicit(&TAKE_CHECKPOINT_AND_EXIT, memory_order_acquire);
}


// Use the ordinary contiguous validation sequence with a fresh state key.
// Some FILEVALIDATOR functions only seed the subsequent CANDIDATEVALIDATOR;
// only the combined complete verdict can be published. The temporary candidate
// cannot remap bytes, publish partials, or enter fragmented recovery.
static bool unaligned_validate(uint32_t type, uint64_t start, const char *data,
                                uint64_t available, uint64_t *length,
                                uint32_t *identified_type, char label[32]) {
  SearchSpec *spec = &scalpel_state.search_specs[type];
  CarveInfo candidate = {0};
  bool validates = false, promising = false;
  uint64_t validates_to = 0;
  candidate.needleidx = type;
  candidate.workload = VALIDATE_FILE;
  candidate.filetype = spec->FILETYPE;
  candidate.searchtype = spec->SEARCHTYPE;
  candidate.flavor = NO_FLAVOR;
  candidate.start = filemirror_apparent_location(scalpel_state.filemirror, start);
  candidate.stop = candidate.start + available - 1;
  candidate.qposition = INT64_MAX;
  candidate.newblock = -1;
  candidate.block_choice_start = -2;
  uuid_generate_random(candidate.binuuid);
  uuid_clear(candidate.clone_binuuid);
  gen_carve_hash_key(candidate.carvehashkey, &candidate);
  if (scalpel_state.mode_verbose) {
    lock_fprintf(stdout, "Unaligned validation: %s at physical byte %" PRIu64 ".\n", spec->FILETYPE, start);
  }
  spec->FILEVALIDATOR((char *)data, available, &validates, &validates_to,
                      &promising, type, scalpel_state.blocksize, candidate.carvehashkey);
  const bool file_bounds_valid = !validates || validates_to < available;
  const uint64_t validation_limit = validates && validates_to < available ? validates_to + 1 : available;
  if (file_bounds_valid && spec->CANDIDATEVALIDATOR) {
    init_physical_byte_view(scalpel_state.filemirror, &candidate.b, start, validation_limit);
    candidate.stop = candidate.start + validation_limit - 1;
    BlockVector *view = candidate.b;
    filemirror_begin_byte_validation(view);
    spec->CANDIDATEVALIDATOR(&candidate, &validates, &validates_to, &promising);
    filemirror_end_byte_validation(view);
    if (candidate.b != view) {
      handle_error(SCALPEL_GENERAL_ABORT, "A validation hook replaced a transient candidate", __LINE__, __FILE__);
    }
    validates = validates && blockvector_byte_view_unchanged(view)
                && validates_to < blockvector_get_data_length(candidate.b);
  }
  validates = validates && file_bounds_valid && validates_to < validation_limit
              && candidate.needleidx >= 0 && (uint32_t)candidate.needleidx < scalpel_state.num_specs;
  if (validates) {
    *identified_type = candidate.needleidx;
    SearchSpec *identified = &scalpel_state.search_specs[*identified_type];
    snprintf(label, 32, "%s", identified->FILETYPE);
    if (identified->OUTPUTTYPEFUNC) {
      if (!candidate.b) {
        init_physical_byte_view(scalpel_state.filemirror, &candidate.b, start, validates_to + 1);
      }
      blockvector_set_data_length(candidate.b, validates_to + 1);
      resize_blockvector(candidate.b, CEILDIV(validates_to + 1, scalpel_state.blocksize));
      OutputSnapshot snapshot;
      blockvector_get_output_snapshot(candidate.b, &snapshot);
      const char *name = identified->OUTPUTTYPEFUNC(&snapshot);
      if (name && unaligned_type_label(name)) {
        snprintf(label, 32, "%s", name);
      }
    }
  }
  if (candidate.b) {
    free_blockvector(&candidate.b);
  }
  if (candidate.best_choices) {
    destroy_queue(candidate.best_choices);
    free(candidate.best_choices);
  }
  carve_free_state(candidate.carvehashkey);
  *length = validates ? validates_to + 1 : 0;
  return *length > 0;
}


static void recover_unaligned_files(void) {
  time_t last_checkpoint = time(NULL), last_status = last_checkpoint;
  uint64_t handled = 0;
  const char *exit_after = getenv("SCALPEL3_TEST_UNALIGNED_EXIT_AFTER");
  uint64_t test_exit = exit_after ? strtoull(exit_after, NULL, 10) : 0;
  frame_message("UNALIGNED CONTIGUOUS RECOVERY STARTING (-E)");
  lock_fprintf(stdout, "Complete-file checks without block coverage or reservations. Enabled types:");
  for (uint32_t type = 0; type < scalpel_state.num_specs; type++) {
    if (!scalpel_state.search_specs[type].MASTER && scalpel_state.search_specs[type].FILEVALIDATOR) {
      lock_fprintf(stdout, " %s", scalpel_state.search_specs[type].FILETYPE);
    }
  }
  lock_fprintf(stdout, ".\n");
  atomic_store_explicit(&RESTARTABLE_CHECKPOINT_AVAILABLE, true, memory_order_release);
  if (!scalpel_state.restore_from_checkpoint) {
    save_checkpoint();
  }
  checkpoint_open_progress_request_gate();
  for (; scalpel_state.unaligned_type < scalpel_state.num_specs; scalpel_state.unaligned_type++) {
    SearchSpec *spec = &scalpel_state.search_specs[scalpel_state.unaligned_type];
    if (!unaligned_checkpoint_boundary(&last_checkpoint)) {
      break;
    }
    if (spec->MASTER || !spec->FILEVALIDATOR || !spec->offsets.numheaders) {
      scalpel_state.unaligned_after = 0;
      continue;
    }
    uint64_t count = spec->offsets.numheaders;
    if (count > SIZE_MAX / sizeof(uint64_t)) {
      handle_error(SCALPEL_GENERAL_ABORT, "Too many unaligned headers", __LINE__, __FILE__);
    }
    uint64_t *headers = malloc(count * sizeof(*headers));
    check_memory_allocation(headers, __LINE__, __FILE__, "unaligned header order");
    memcpy(headers, spec->offsets.headers, count * sizeof(*headers));
    qsort(headers, count, sizeof(*headers), unaligned_offset_compare);
    bool interrupted = false;
    for (uint64_t i = 0; i < count; i++) {
      uint64_t start = headers[i];
      if (start < scalpel_state.unaligned_after || start % scalpel_state.blocksize == 0) {
        continue;
      }
      if (!unaligned_checkpoint_boundary(&last_checkpoint)) {
        interrupted = true;
        break;
      }
      uint64_t available = 0, length = 0;
      uint32_t identified_type = scalpel_state.unaligned_type;
      char path[PATH_MAX], label[32];
      bool reused = unaligned_reuse(spec, start, path, label, &length);
      const char *data = filemirror_physical_view(scalpel_state.filemirror, start,
                                                 spec->MAXIMUMSIZE, &available);
      if (reused || (data && available >= spec->MINIMUMSIZE && available <= SIZE_MAX)) {
        bool complete = reused || unaligned_validate(scalpel_state.unaligned_type,
                                                     start, data, available, &length, &identified_type, label);
        SearchSpec *identified = &scalpel_state.search_specs[identified_type];
        if (complete && length > 0 && (reused || length <= available)
            && length >= spec->MINIMUMSIZE && length <= spec->MAXIMUMSIZE
            && length >= identified->MINIMUMSIZE && length <= identified->MAXIMUMSIZE) {
          unsigned char digest[SHA256_DIGEST_LENGTH];
          char hash[65];
          bool suppress = false;
          if (!reused && identified->DONTCARVE) {
            SHA256((const unsigned char *)data, length, digest);
            sprinthex(hash, (char *)digest, sizeof(digest), false);
            suppress = identified->DONTCARVE((char *)data, length, hash);
          }
          if (!suppress) {
            if (!reused) {
              unaligned_output_path(spec, start, label, path, true);
              filemirror_write_unaligned(scalpel_state.filemirror, start, length, path);
            }
            scalpel_state.unaligned_files++;
            atomic_fetch_add_explicit(&scalpel_state.files_written, 1, memory_order_acq_rel);
            scalpel_log("Unaligned %s: byte offset %" PRIu64 ", length %" PRIu64 "%s.\n",
                        label, start, length, reused ? " (verified existing output)" : "");
          }
        }
      }
      scalpel_state.unaligned_after = start + 1;
      handled++;
      if (test_exit && handled == test_exit) {
        atomic_store_explicit(&TAKE_CHECKPOINT_AND_EXIT, true, memory_order_release);
      }
      if (time(NULL) - last_status >= 2) {
        last_status = time(NULL);
        lock_fprintf(stdout, "Status: unaligned %s, header %" PRIu64 " / %" PRIu64
                     ", complete files %" PRIu64 "%s.\n", spec->FILETYPE, i + 1, count,
                     scalpel_state.unaligned_files, checkpoint_pending_status());
      }
    }
    free(headers);
    if (interrupted || !unaligned_checkpoint_boundary(&last_checkpoint)) {
      break;
    }
    scalpel_state.unaligned_after = 0;
  }
  if (!atomic_load_explicit(&TAKE_CHECKPOINT_AND_EXIT, memory_order_acquire)) {
    scalpel_state.unaligned_complete = true;
    save_checkpoint();
    frame_message("UNALIGNED CONTIGUOUS RECOVERY COMPLETE");
    if (getenv("SCALPEL3_TEST_UNALIGNED_EXIT_BEFORE_CONTIGUOUS")) {
      atomic_store_explicit(&TAKE_CHECKPOINT_AND_EXIT, true, memory_order_release);
    }
  }
  unaligned_checkpoint_boundary(&last_checkpoint);
  checkpoint_close_progress_request_gate();
}
