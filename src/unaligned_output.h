// SPDX-License-Identifier: GPL-3.0-only
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors. See LICENSE.md and AUTHORS.

// Included only by filemirror.c. These synchronous byte-range operations never
// create a BlockVector or enter the coverage/reservation machinery.
static void unaligned_output_paths(const char *pathname, char *metadata, char *directory);
static FILE *unaligned_open_regular(const char *pathname);


static void unaligned_output_paths(const char *pathname, char *metadata, char *directory) {
  int n = snprintf(metadata, PATH_MAX, "%s.BYTERANGE.txt", pathname);
  const char *slash = strrchr(pathname, '/');
  if (n < 0 || n >= PATH_MAX || !slash || (size_t)(slash - pathname) >= PATH_MAX) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Unaligned output pathname is too long", __LINE__, __FILE__);
  }
  size_t count = slash - pathname;
  memcpy(directory, pathname, count);
  directory[count] = 0;
}


static FILE *unaligned_open_regular(const char *pathname) {
  int fd = open(pathname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  struct stat st;
  if (fd < 0) {
    return NULL;
  }
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
    close(fd);
    errno = EINVAL;
    return NULL;
  }
  FILE *fp = fdopen(fd, "rb");
  if (!fp) {
    close(fd);
  }
  return fp;
}


// A checkpoint may precede an already committed output. Verify the occurrence
// and its exact bytes before reuse, so replay does not redo completed parsing.
bool filemirror_reuse_unaligned(FileMirror *state, uint64_t start, uint64_t maximum,
                                const char *pathname, uint64_t *length) {
  char metadata[PATH_MAX], directory[PATH_MAX];
  char saved_hash[65], actual_hash[65];
  unsigned char digest[SHA256_DIGEST_LENGTH];
  unsigned char buffer[65536];
  uint64_t saved_start = 0, saved_length = 0, saved_blocksize = 0, available = 0;
  *length = 0;
  FILE *payload = unaligned_open_regular(pathname);
  if (!payload && errno == ENOENT) {
    return false;
  }
  unaligned_output_paths(pathname, metadata, directory);
  FILE *record = unaligned_open_regular(metadata);
  bool valid = payload && record;
  if (valid) {
    valid = fscanf(record, "SCALPEL3 UNALIGNED 1\nStart: %" SCNu64
                   "\nLength: %" SCNu64 "\nBlocksize: %" SCNu64
                   "\nSHA256: %64[0-9a-f]\n", &saved_start, &saved_length,
                   &saved_blocksize, saved_hash) == 4
            && fgetc(record) == EOF && !ferror(record)
            && saved_start == start && saved_length > 0 && saved_length <= maximum
            && saved_blocksize == state->blocksize && strlen(saved_hash) == 64;
  }
  if (record && fclose(record)) {
    valid = false;
  }
  // Already committed evidence is verified against the physical image, not
  // today's coverage map. An older checkpoint can precede ordinary carving.
  const char *data = NULL;
  if (valid && start < state->filesize && saved_length <= state->filesize - start) {
    data = state->mmap + start;
    available = saved_length;
  }
  valid = valid && data && available == saved_length;
  if (valid) {
    SHA256((const unsigned char *)data, saved_length, digest);
    sprinthex(actual_hash, (char *)digest, sizeof(digest), false);
    valid = !strcmp(saved_hash, actual_hash);
  }
  uint64_t offset = 0;
  while (valid && offset < saved_length) {
    size_t count = saved_length - offset < sizeof(buffer)
                   ? (size_t)(saved_length - offset) : sizeof(buffer);
    valid = fread(buffer, 1, count, payload) == count
            && !memcmp(buffer, data + offset, count);
    offset += count;
  }
  if (valid) {
    valid = fgetc(payload) == EOF && !ferror(payload);
  }
  if (payload && fclose(payload)) {
    valid = false;
  }
  if (!valid) {
    handle_error(SCALPEL_ERROR_FILE_WRITE,
                 "Existing UNALIGNED output or byte provenance does not match; refusing to overwrite",
                 __LINE__, __FILE__);
  }
  *length = saved_length;
  return true;
}


// The caller holds the invocation's output lock and processes only one byte
// range at a time. Stale reservations are cleaned by checkpoint restoration.
bool filemirror_write_unaligned(FileMirror *state, uint64_t start, uint64_t length,
                                const char *pathname) {
  char staging[PATH_MAX], metadata[PATH_MAX], meta_staging[PATH_MAX], directory[PATH_MAX];
  unsigned char digest[SHA256_DIGEST_LENGTH];
  char hash[65];
  uint64_t available = 0, saved_length = 0;
  const char *data = filemirror_physical_view(state, start, length, &available);
  if (!data || available != length || start % state->blocksize == 0) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, "Invalid unaligned byte range", __LINE__, __FILE__);
  }
  if (filemirror_reuse_unaligned(state, start, length, pathname, &saved_length)) {
    if (saved_length != length) {
      handle_error(SCALPEL_ERROR_FILE_WRITE, "Conflicting unaligned length", __LINE__, __FILE__);
    }
    return false;
  }
  if (filemirror_reserve_output(pathname, UNALIGNED, staging) != FILE_PUBLICATION_RESERVED) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, (char *)pathname, __LINE__, __FILE__);
  }
  file_publication_test_crash_after(UNALIGNED, "data-write-started");
  FILE *fp = fopen(staging, "wb");
  bool written = fp && fwrite(data, 1, length, fp) == length;
  if (fp && !checkpoint_durable_close(fp)) {
    written = false;
  }
  if (!written) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, (char *)pathname, __LINE__, __FILE__);
  }
  file_publication_test_crash_after(UNALIGNED, "data-staged");
  SHA256((const unsigned char *)data, length, digest);
  sprinthex(hash, (char *)digest, sizeof(digest), false);
  unaligned_output_paths(pathname, metadata, directory);
  if (!filemirror_staging_path(metadata, meta_staging)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, metadata, __LINE__, __FILE__);
  }
  fp = fopen(meta_staging, "wb");
  written = fp != NULL;
  if (fp) {
    lock_fprintf(fp, "SCALPEL3 UNALIGNED 1\nStart: %" PRIu64
                     "\nLength: %" PRIu64 "\nBlocksize: %" PRIu64
                     "\nSHA256: %s\n", start, length, state->blocksize, hash);
    written = !ferror(fp);
  }
  if (fp && !checkpoint_durable_close(fp)) {
    written = false;
  }
  if (!written || !checkpoint_atomic_replace(meta_staging, metadata, directory)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, metadata, __LINE__, __FILE__);
  }
  file_publication_test_crash_after(UNALIGNED, "blockvector-published");
  if (filemirror_publish_staged_file(staging, pathname, UNALIGNED) != FILE_PUBLISHED
      || !checkpoint_sync_directory(directory)) {
    handle_error(SCALPEL_ERROR_FILE_WRITE, (char *)pathname, __LINE__, __FILE__);
  }
  file_publication_test_crash_after(UNALIGNED, "data-published");
  return true;
}
