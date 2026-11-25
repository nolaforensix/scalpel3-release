// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Golden G. Richard III and contributors.
// Internal, disposable PROMISING pathname hints. Reservations remain authoritative.
#ifndef SCALPEL_PROMISING_OUTPUT_H
#define SCALPEL_PROMISING_OUTPUT_H

#include <dirent.h>
#include <openssl/evp.h>

#ifndef PROMISING_ROUTE_ENTRIES
#define PROMISING_ROUTE_ENTRIES 2048
#endif
#ifndef PROMISING_ROUTE_SCAN_LIMIT
#define PROMISING_ROUTE_SCAN_LIMIT 16384
#endif
#ifndef PROMISING_ROUTE_BYTE_LIMIT
#define PROMISING_ROUTE_BYTE_LIMIT (12U * 1024U * 1024U)
#endif
#define PROMISING_ROUTE_NAMESPACES 8
#define PROMISING_ROUTE_PAYLOAD_LIMIT (64U * 1024U * 1024U)
#define PROMISING_ROUTE_SLOT_LIMIT 131072U
#define PROMISING_ROUTE_VERIFY_LIMIT 8

#ifdef SCALPEL3_TEST_PROMISING_ROUTE
void promising_route_test_hook(const char *event, const char *path);
#define PROMISING_ROUTE_HOOK(event, path) promising_route_test_hook(event, path)
#else
#define PROMISING_ROUTE_HOOK(event, path) ((void)0)
#endif

typedef struct PromisingIdentity {
  uuid_t primary;
  uuid_t clone;
  char type[64];
  bool chopped;
  uint64_t length;
  uint64_t blocksize;
  uint64_t slots;
  unsigned char bytes[SHA256_DIGEST_LENGTH];
  unsigned char mapping[SHA256_DIGEST_LENGTH];
} PromisingIdentity;

typedef struct PromisingNamespace {
  char root[PATH_MAX];
  char canonical_root[PATH_MAX];
  char image[PATH_MAX];
  FileMirror *mirror;
  struct stat root_stat;
  struct stat image_stat;
  bool scan_allowed;
  bool scan_started;
  bool scan_complete;
} PromisingNamespace;

typedef struct PromisingPathHint {
  PromisingIdentity identity;
  char path[PATH_MAX];
  char stage_name[96];
  dev_t stage_device;
  ino_t stage_inode;
  uint64_t serial;
  uint32_t namespace_index;
  bool valid;
  bool known;
  bool owned_stage;
} PromisingPathHint;

typedef struct PromisingRouteRequest {
  PromisingIdentity identity;
  PromisingNamespace space;
  // Naming hashes raw candidate bytes, not necessarily the emitted/chopped view.
  char raw_filename_hash[SHA256_DIGEST_LENGTH * 2 + 1];
  int32_t namespace_index;
  uint32_t verify_attempts;
  bool old_scan_started;
  bool valid;
} PromisingRouteRequest;

typedef struct PromisingRouteProof {
  struct stat data;
  struct stat sidecar;
  bool complete;
  bool metadata;
} PromisingRouteProof;

static pthread_mutex_t promising_route_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t promising_route_seed_done = PTHREAD_COND_INITIALIZER;
#define PROMISING_ROUTE_SEED_BYTES \
  (PROMISING_ROUTE_BYTE_LIMIT >= 32768U + sizeof(PromisingPathHint) ? 32768U : 0U)
#define PROMISING_ROUTE_HINT_BYTES \
  (PROMISING_ROUTE_BYTE_LIMIT > PROMISING_ROUTE_SEED_BYTES \
       ? PROMISING_ROUTE_BYTE_LIMIT - (PROMISING_ROUTE_SEED_BYTES ? PROMISING_ROUTE_SEED_BYTES : 1U) : 0U)
#define PROMISING_ROUTE_STORAGE \
  ((PROMISING_ROUTE_HINT_BYTES / sizeof(PromisingPathHint)) < PROMISING_ROUTE_ENTRIES \
       ? (PROMISING_ROUTE_HINT_BYTES / sizeof(PromisingPathHint)) : PROMISING_ROUTE_ENTRIES)
static PromisingPathHint promising_route_hints[PROMISING_ROUTE_STORAGE > 0 ? PROMISING_ROUTE_STORAGE : 1];
static unsigned char promising_route_seed_bits[PROMISING_ROUTE_SEED_BYTES > 0 ? PROMISING_ROUTE_SEED_BYTES : 1];
static PromisingNamespace promising_route_spaces[PROMISING_ROUTE_NAMESPACES];
static uint32_t promising_route_space_count;
static uint32_t promising_route_replace;
static uint64_t promising_route_serial = 1;
static PromisingNamespace promising_route_initial_space;
static char promising_route_initial_directory[PATH_MAX];
static struct stat promising_route_initial_directory_stat;
static bool promising_route_initial_valid;
static bool promising_route_restored_valid;

static bool promising_route_same_file(const struct stat *a, const struct stat *b);
static bool promising_route_namespace(PromisingNamespace *space);
static bool promising_route_same_namespace(const PromisingNamespace *a, const PromisingNamespace *b);
static void promising_route_start(void);
static uint32_t promising_route_capacity(void);
static void promising_route_u64(unsigned char *out, uint64_t value);
static bool promising_route_identity(CarveInfo *candidate, BlockVector *b, const char *type, PromisingIdentity *identity);
static bool promising_route_same_name(const PromisingIdentity *a, const PromisingIdentity *b);
static bool promising_route_same_identity(const PromisingIdentity *a, const PromisingIdentity *b);
static void promising_route_prepare(CarveInfo *candidate, BlockVector *b, const char *type, PromisingRouteRequest *request);
static int promising_route_open(const PromisingNamespace *space, const char *path);
static int promising_route_line(FILE *fp, char line[256], uint64_t *remaining);
static bool promising_route_number(const char **text, uint64_t *value);
static bool promising_route_metadata(FILE *fp, BlockVector *b, const PromisingIdentity *identity);
static bool promising_route_verify(const PromisingNamespace *space, const PromisingPathHint *hint,
                                    BlockVector *b, const PromisingIdentity *identity, PromisingRouteProof *proof);
static bool promising_route_recheck(const PromisingNamespace *space, const PromisingPathHint *hint,
                                     const PromisingRouteProof *proof);
static bool promising_route_parse_name(const char *name, PromisingIdentity *identity);
static bool promising_route_seed_member(const PromisingIdentity *identity, const char *raw_hash, bool insert);
static void promising_route_scan(uint32_t space_index, int directory, const char *relative,
                                  uint32_t depth, bool promising, uint32_t *remaining);
static void promising_route_seed(uint32_t space_index);
static bool promising_route_scan_old(PromisingRouteRequest *request, BlockVector *b,
                                    int directory, const char *relative, uint32_t depth,
                                    bool promising, uint32_t *remaining,
                                    PromisingPathHint *hint, PromisingRouteProof *proof);
static bool promising_route_find_old(PromisingRouteRequest *request, BlockVector *b,
                                    char *path, char *stage, FilePublicationReservation *reservation);
static bool promising_route_find(PromisingRouteRequest *request, BlockVector *b,
                                  char *path, char *stage, FilePublicationReservation *reservation);
static bool promising_route_current_invocation(const PromisingNamespace *space);
static bool promising_route_find_canonical(PromisingRouteRequest *request, CarveInfo *candidate,
                                          BlockVector *b, const char *type, char *path,
                                          char *stage, FilePublicationReservation *reservation);
static void promising_route_reserved(const PromisingRouteRequest *request, const char *path, const char *stage);
static FilePublicationReservation promising_route_reserve_new(char *path, char *stage);

// Compare identity and modification stamps, not struct padding or access time.
static bool promising_route_same_file(const struct stat *a, const struct stat *b) {
  if (a->st_dev != b->st_dev || a->st_ino != b->st_ino || a->st_size != b->st_size
      || a->st_mode != b->st_mode) {
    return false;
  }
#ifdef __APPLE__
  return a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec
      && a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec
      && a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec
      && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
  return a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec
      && a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

// Preserve lexical paths for the writer's staging-name hash. Canonical paths and
// inode identity are separate namespace evidence; ordinary relative -o is valid.
static bool promising_route_namespace(PromisingNamespace *space) {
  char canonical[PATH_MAX];
  memset(space, 0, sizeof(*space));
  if (! realpath(scalpel_state.base_output_directory, canonical)
      || lstat(scalpel_state.base_output_directory, &space->root_stat) != 0
      || ! S_ISDIR(space->root_stat.st_mode)
      || ! scalpel_state.image_pathname[0]
      || stat(scalpel_state.image_pathname, &space->image_stat) != 0) {
    return false;
  }
  strcpy(space->root, scalpel_state.base_output_directory);
  strcpy(space->canonical_root, canonical);
  strcpy(space->image, scalpel_state.image_pathname);
  space->mirror = scalpel_state.filemirror;
  return space->mirror != NULL;
}

static bool promising_route_same_namespace(const PromisingNamespace *a, const PromisingNamespace *b) {
  return a->mirror == b->mirror && ! strcmp(a->root, b->root) && ! strcmp(a->image, b->image)
      && ! strcmp(a->canonical_root, b->canonical_root)
      && a->root_stat.st_dev == b->root_stat.st_dev && a->root_stat.st_ino == b->root_stat.st_ino
      && promising_route_same_file(&a->image_stat, &b->image_stat);
}

// Called only before publishers start, after native restore reconciliation.
// Sidecars carry no image identity: only this checkpoint's initial root may seed.
static void promising_route_start(void) {
  memset(promising_route_hints, 0, sizeof(promising_route_hints));
  memset(promising_route_seed_bits, 0, sizeof(promising_route_seed_bits));
  memset(promising_route_spaces, 0, sizeof(promising_route_spaces));
  promising_route_space_count = promising_route_replace = 0;
  promising_route_serial = 1;
  // Native startup creates a fresh invocation before this hook, even on restore.
  // Remember that boundary independently of the optional pathname hint cache.
  promising_route_initial_valid = promising_route_namespace(&promising_route_initial_space)
      && strlen(scalpel_state.output_directory) < sizeof(promising_route_initial_directory)
      && lstat(scalpel_state.output_directory, &promising_route_initial_directory_stat) == 0
      && S_ISDIR(promising_route_initial_directory_stat.st_mode);
  promising_route_initial_directory[0] = 0;
  if (promising_route_initial_valid) {
    strcpy(promising_route_initial_directory, scalpel_state.output_directory);
  }
  promising_route_restored_valid = scalpel_state.restore_from_checkpoint && promising_route_initial_valid;
}

static uint32_t promising_route_capacity(void) {
  const size_t bytes = PROMISING_ROUTE_HINT_BYTES / sizeof(PromisingPathHint);
  return bytes < PROMISING_ROUTE_ENTRIES ? (uint32_t)bytes : PROMISING_ROUTE_ENTRIES;
}

static void promising_route_u64(unsigned char *out, uint64_t value) {
  for (uint32_t i = 0; i < 8; i++) {
    out[7 - i] = (unsigned char)(value >> (i * 8));
  }
}

// Hash exactly emitted bytes, then canonical physical slots including the tail.
// This optional optimization deliberately tolerates digest-allocation failure.
static bool promising_route_identity(CarveInfo *candidate, BlockVector *b, const char *type, PromisingIdentity *identity) {
  OutputSnapshot view;
  blockvector_get_output_snapshot(b, &view);
  memset(identity, 0, sizeof(*identity));
  if (! view.data || ! view.present || ! view.length || ! view.blocksize
      || view.length > PROMISING_ROUTE_PAYLOAD_LIMIT || view.numblocks > PROMISING_ROUTE_SLOT_LIMIT
      || view.numblocks < CEILDIV(view.length, view.blocksize)
      || strlen(type) >= sizeof(identity->type)) {
    return false;
  }
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (! ctx) {
    return false;
  }
  bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
  static const unsigned char zero[4096] = {0};
  uint64_t offset = 0;
  for (uint64_t i = 0; ok && offset < view.length; i++) {
    uint64_t length = view.length - offset < view.blocksize ? view.length - offset : view.blocksize;
    if (view.present[i]) {
      ok = EVP_DigestUpdate(ctx, view.data + offset, (size_t)length) == 1;
    }
    else {
      for (uint64_t left = length; ok && left;) {
        const size_t chunk = left < sizeof(zero) ? (size_t)left : sizeof(zero);
        ok = EVP_DigestUpdate(ctx, zero, chunk) == 1;
        left -= chunk;
      }
    }
    offset += length;
  }
  ok = ok && EVP_DigestFinal_ex(ctx, identity->bytes, NULL) == 1
       && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
  for (uint64_t i = 0; ok && i < view.numblocks; i++) {
    unsigned char slot[17];
    const int64_t actual = view.present[i] ? blockvector_get_actual_blocknumber(b, i) : 0;
    if (actual < 0) {
      ok = false;
      break;
    }
    promising_route_u64(slot, i);
    slot[8] = view.present[i] ? 1 : 0;
    promising_route_u64(slot + 9, (uint64_t)actual);
    ok = EVP_DigestUpdate(ctx, slot, sizeof(slot)) == 1;
  }
  ok = ok && EVP_DigestFinal_ex(ctx, identity->mapping, NULL) == 1;
  EVP_MD_CTX_free(ctx);
  uuid_copy(identity->primary, candidate->binuuid);
  uuid_copy(identity->clone, candidate->clone_binuuid);
  strcpy(identity->type, type);
  identity->chopped = candidate->chopped;
  identity->length = view.length;
  identity->blocksize = view.blocksize;
  identity->slots = view.numblocks;
  return ok;
}

static bool promising_route_same_name(const PromisingIdentity *a, const PromisingIdentity *b) {
  return ! uuid_compare(a->primary, b->primary) && ! uuid_compare(a->clone, b->clone)
      && a->chopped == b->chopped && ! strcmp(a->type, b->type);
}

static bool promising_route_same_identity(const PromisingIdentity *a, const PromisingIdentity *b) {
  return promising_route_same_name(a, b) && a->length == b->length
      && a->blocksize == b->blocksize && a->slots == b->slots
      && ! memcmp(a->bytes, b->bytes, sizeof(a->bytes))
      && ! memcmp(a->mapping, b->mapping, sizeof(a->mapping));
}

static void promising_route_prepare(CarveInfo *candidate, BlockVector *b, const char *type, PromisingRouteRequest *request) {
  memset(request, 0, sizeof(*request));
  request->namespace_index = -1;
  request->valid = promising_route_capacity() && promising_route_namespace(&request->space)
      && promising_route_identity(candidate, b, type, &request->identity);
}

// Walk relative to the recorded root without following intermediate symlinks.
static int promising_route_open(const PromisingNamespace *space, const char *path) {
  const size_t root_length = strlen(space->root);
  if (strncmp(path, space->root, root_length) || path[root_length] != '/') {
    return -1;
  }
  char relative[PATH_MAX];
  if (strlen(path + root_length + 1) >= sizeof(relative)) {
    return -1;
  }
  strcpy(relative, path + root_length + 1);
  int fd = open(space->root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat root;
  if (fd < 0) {
    return -1;
  }
  if (fstat(fd, &root) != 0 || root.st_dev != space->root_stat.st_dev || root.st_ino != space->root_stat.st_ino) {
    close(fd);
    return -1;
  }
  char *rest = relative;
  while (rest && *rest) {
    char *part = strsep(&rest, "/");
    // Native invocation paths can contain repeated separators. Skip them only
    // during traversal; keep the lexical path unchanged for staging-name hashes.
    if (! part[0]) {
      continue;
    }
    if (! strcmp(part, ".") || ! strcmp(part, "..")) {
      close(fd);
      return -1;
    }
    int next = openat(fd, part, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (rest ? O_DIRECTORY : O_NONBLOCK));
    close(fd);
    if (next < 0) {
      return -1;
    }
    fd = next;
  }
  return fd;
}

// Count bytes actually consumed, including blank lines, even if a file grows
// after fstat. One bounded lookahead byte distinguishes EOF at the byte limit.
static int promising_route_line(FILE *fp, char line[256], uint64_t *remaining) {
  size_t count = 0;
  while (*remaining) {
    int c = fgetc(fp);
    if (c == EOF) {
      return ! count && ! ferror(fp) ? 0 : -1;
    }
    (*remaining)--;
    if (! c || count == 255) {
      return -1;
    }
    line[count++] = (char)c;
    if (c == '\n') {
      line[count] = 0;
      return 1;
    }
  }
  return -1;
}

static bool promising_route_number(const char **text, uint64_t *value) {
  const char *start = *text + strspn(*text, " \t\r\n");
  if (*start < '0' || *start > '9') {
    return false;
  }
  char *end;
  errno = 0;
  unsigned long long parsed = strtoull(start, &end, 10);
  if (errno || parsed > UINT64_MAX) {
    return false;
  }
  *value = (uint64_t)parsed;
  *text = end;
  return true;
}

// Writer rows are ordered; require the complete grammar and every present slot.
// Reject duplicate/out-of-order rows, overflow, extra text and truncation.
static bool promising_route_metadata(FILE *fp, BlockVector *b, const PromisingIdentity *identity) {
  char line[256];
  uint64_t value;
  uint64_t remaining = 129 + identity->slots * 80;
  const char *text;
  if (promising_route_line(fp, line, &remaining) != 1 || strncmp(line, "Capacity:", 9)) {
    return false;
  }
  text = line + 9;
  if (! promising_route_number(&text, &value) || value != identity->slots
      || strcmp(text + strspn(text, " \t"), "blocks\n")
      || promising_route_line(fp, line, &remaining) != 1 || strncmp(line, "Length:", 7)) {
    return false;
  }
  text = line + 7;
  if (! promising_route_number(&text, &value) || value != identity->length
      || strcmp(text + strspn(text, " \t"), "bytes\n")
      || promising_route_line(fp, line, &remaining) != 1
      || strcmp(line, "Index\t\tActual\t\tApparent\n")) {
    return false;
  }
  OutputSnapshot view;
  blockvector_get_output_snapshot(b, &view);
  uint64_t next = 0;
  int status;
  while ((status = promising_route_line(fp, line, &remaining)) == 1) {
    uint64_t index, actual, apparent;
    // Trailing blank lines are harmless, but no unparsed non-whitespace is.
    if (strspn(line, " \t\r\n") == strlen(line)) {
      continue;
    }
    text = line;
    if (! promising_route_number(&text, &index) || ! promising_route_number(&text, &actual)
        || ! promising_route_number(&text, &apparent)
        || text[strspn(text, " \t\r\n")] || index < next || index >= identity->slots
        || actual >= CEILDIV(filemirror_filesize(scalpel_state.filemirror), identity->blocksize)
        || apparent >= CEILDIV(filemirror_filesize(scalpel_state.filemirror), identity->blocksize)) {
      return false;
    }
    while (next < index) {
      if (view.present[next++]) {
        return false;
      }
    }
    if (! view.present[index] || actual != (uint64_t)blockvector_get_actual_blocknumber(b, index)) {
      return false;
    }
    next++;
  }
  while (next < identity->slots) {
    if (view.present[next++]) {
      return false;
    }
  }
  return status == 0;
}

// Verification uses open files and bounded streaming buffers, outside locks.
static bool promising_route_verify(const PromisingNamespace *space, const PromisingPathHint *hint,
                                    BlockVector *b, const PromisingIdentity *identity, PromisingRouteProof *proof) {
  memset(proof, 0, sizeof(*proof));
  int fd = promising_route_open(space, hint->path);
  if (fd < 0) {
    if (! hint->owned_stage) {
      return false;
    }
    PROMISING_ROUTE_HOOK("final-open-missed", hint->path);
    char stage[PATH_MAX];
    const char *slash = strrchr(hint->path, '/');
    if (! slash || snprintf(stage, sizeof(stage), "%.*s/%s", (int)(slash - hint->path),
                            hint->path, hint->stage_name) >= (int)sizeof(stage)) {
      return false;
    }
    fd = promising_route_open(space, stage);
    if (fd < 0) {
      return false;
    }
    bool pending = fstat(fd, &proof->data) == 0 && S_ISREG(proof->data.st_mode)
        && proof->data.st_dev == hint->stage_device && proof->data.st_ino == hint->stage_inode;
    close(fd);
    return pending;
  }
  bool ok = fstat(fd, &proof->data) == 0 && S_ISREG(proof->data.st_mode)
      && proof->data.st_size >= 0 && (uint64_t)proof->data.st_size == identity->length;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  ok = ok && ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
  unsigned char buffer[65536], hash[SHA256_DIGEST_LENGTH];
  uint64_t remaining = identity->length;
  while (ok && remaining) {
    const size_t count = remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);
    ssize_t got = read(fd, buffer, count);
    if (got <= 0) {
      ok = false;
    }
    else {
      ok = EVP_DigestUpdate(ctx, buffer, (size_t)got) == 1;
      remaining -= (uint64_t)got;
    }
  }
  struct stat after;
  ok = ok && EVP_DigestFinal_ex(ctx, hash, NULL) == 1 && ! memcmp(hash, identity->bytes, sizeof(hash))
      && fstat(fd, &after) == 0 && promising_route_same_file(&proof->data, &after);
  EVP_MD_CTX_free(ctx);
  close(fd);
  if (! ok) {
    return false;
  }
  proof->complete = true;
  proof->metadata = scalpel_state.write_blockvectors || ! hint->owned_stage;
  if (! proof->metadata) {
    return proof->data.st_dev == hint->stage_device && proof->data.st_ino == hint->stage_inode;
  }
  char sidecar[PATH_MAX];
  if (snprintf(sidecar, sizeof(sidecar), "%s.BLOCKVECTOR.txt", hint->path) >= (int)sizeof(sidecar)) {
    return false;
  }
  fd = promising_route_open(space, sidecar);
  if (fd < 0) {
    return false;
  }
  ok = fstat(fd, &proof->sidecar) == 0 && S_ISREG(proof->sidecar.st_mode)
      && proof->sidecar.st_size > 0 && proof->sidecar.st_size <= 128 + (off_t)identity->slots * 80;
  PROMISING_ROUTE_HOOK("sidecar-open", hint->path);
  FILE *fp = fdopen(fd, "r");
  if (! fp) {
    close(fd);
    return false;
  }
  ok = ok && promising_route_metadata(fp, b, identity)
      && fstat(fd, &after) == 0 && promising_route_same_file(&proof->sidecar, &after);
  fclose(fp);
  return ok;
}

static bool promising_route_recheck(const PromisingNamespace *space, const PromisingPathHint *hint,
                                     const PromisingRouteProof *proof) {
  char path[PATH_MAX];
  strcpy(path, hint->path);
  if (! proof->complete) {
    const char *slash = strrchr(hint->path, '/');
    if (! slash || snprintf(path, sizeof(path), "%.*s/%s", (int)(slash - hint->path),
                            hint->path, hint->stage_name) >= (int)sizeof(path)) {
      return false;
    }
  }
  int fd = promising_route_open(space, path);
  struct stat st;
  if (fd < 0) {
    return false;
  }
  bool ok = fstat(fd, &st) == 0 && (proof->complete ? promising_route_same_file(&proof->data, &st)
      : S_ISREG(st.st_mode) && st.st_dev == hint->stage_device && st.st_ino == hint->stage_inode);
  close(fd);
  if (ok && proof->metadata) {
    if (snprintf(path, sizeof(path), "%s.BLOCKVECTOR.txt", hint->path) >= (int)sizeof(path)) {
      return false;
    }
    fd = promising_route_open(space, path);
    if (fd < 0) {
      return false;
    }
    ok = fstat(fd, &st) == 0 && promising_route_same_file(&proof->sidecar, &st);
    close(fd);
  }
  return ok;
}

static bool promising_route_parse_name(const char *name, PromisingIdentity *identity) {
  memset(identity, 0, sizeof(*identity));
  if (strlen(name) < 151 || strncmp(name, "UUIDS-$$", 8) || strncmp(name + 44, "$$", 2)
      || strncmp(name + 82, "$$-", 3)) {
    return false;
  }
  char uuid[37];
  memcpy(uuid, name + 8, 36);
  uuid[36] = 0;
  if (uuid_parse(uuid, identity->primary)) {
    return false;
  }
  memcpy(uuid, name + 46, 36);
  if (uuid_parse(uuid, identity->clone)) {
    return false;
  }
  for (uint32_t i = 85; i < 149; i++) {
    if (! ((name[i] >= '0' && name[i] <= '9') || (name[i] >= 'a' && name[i] <= 'f'))) {
      return false;
    }
  }
  const char *tail = name + 149;
  if (! strncmp(tail, "-CHOPPED", 8)) {
    identity->chopped = true;
    tail += 8;
  }
  // Collision suffixes distinguish pathnames only, never publication identity.
  if (! strncmp(tail, "-P", 2)) {
    if (strlen(tail) < 34) {
      return false;
    }
    for (uint32_t i = 2; i < 34; i++) {
      if (! ((tail[i] >= '0' && tail[i] <= '9') || (tail[i] >= 'a' && tail[i] <= 'f'))) {
        return false;
      }
    }
    tail += 34;
  }
  if (*tail++ != '.' || ! *tail || strlen(tail) >= sizeof(identity->type)) {
    return false;
  }
  for (const char *p = tail; *p; p++) {
    if (! ((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-')) {
      return false;
    }
  }
  strcpy(identity->type, tail);
  return true;
}

// The immutable restore-seed screen remembers names, not proof or path ownership.
// Include names even when the hint cache is full. New publications do not fill
// this screen: current-invocation reuse already has hint/canonical lookup.
// Unseen names (including beyond the seed budget) use ordinary publication.
static bool promising_route_seed_member(const PromisingIdentity *identity, const char *raw_hash, bool insert) {
  if (! PROMISING_ROUTE_SEED_BYTES) {
    return false;
  }
  unsigned char key[2 * sizeof(uuid_t) + 1 + sizeof(identity->type) + SHA256_DIGEST_LENGTH * 2] = {0};
  memcpy(key, identity->primary, sizeof(uuid_t));
  memcpy(key + sizeof(uuid_t), identity->clone, sizeof(uuid_t));
  key[2 * sizeof(uuid_t)] = identity->chopped ? 1 : 0;
  memcpy(key + 2 * sizeof(uuid_t) + 1, identity->type, strlen(identity->type));
  memcpy(key + 2 * sizeof(uuid_t) + 1 + sizeof(identity->type), raw_hash, SHA256_DIGEST_LENGTH * 2);
  unsigned char hash[SHA256_DIGEST_LENGTH];
  if (! SHA256(key, sizeof(key), hash)) {
    if (insert) {
      memset(promising_route_seed_bits, 0xff, sizeof(promising_route_seed_bits));
    }
    return true;
  }
  for (uint32_t i = 0; i < 4; i++) {
    uint32_t bit = ((uint32_t)hash[4 * i] << 24) | ((uint32_t)hash[4 * i + 1] << 16)
        | ((uint32_t)hash[4 * i + 2] << 8) | hash[4 * i + 3];
    bit %= sizeof(promising_route_seed_bits) * 8;
    const unsigned char mask = (unsigned char)(1U << (bit % 8));
    if (insert) {
      promising_route_seed_bits[bit / 8] |= mask;
    }
    else if (! (promising_route_seed_bits[bit / 8] & mask)) {
      return false;
    }
  }
  return true;
}

// Each namespace is scanned at most once. Only bounded filename hints are kept;
// no payloads are hashed until a matching candidate actually asks to publish.
static void promising_route_scan(uint32_t space_index, int directory, const char *relative,
                                  uint32_t depth, bool promising, uint32_t *remaining) {
  DIR *dir = fdopendir(directory);
  if (! dir) {
    close(directory);
    return;
  }
  struct dirent *item;
  while (*remaining && (item = readdir(dir))) {
    (*remaining)--;
    if (! strcmp(item->d_name, ".") || ! strcmp(item->d_name, "..")) {
      continue;
    }
    char child[PATH_MAX];
    if (snprintf(child, sizeof(child), "%s%s%s", relative, relative[0] ? "/" : "", item->d_name) >= (int)sizeof(child)) {
      continue;
    }
    struct stat st;
    if (fstatat(dirfd(dir), item->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      continue;
    }
    if (S_ISDIR(st.st_mode) && depth < 3
        && (depth == 0 || promising || ! strcmp(item->d_name, "PROMISING"))) {
      int fd = openat(dirfd(dir), item->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (fd >= 0) {
        promising_route_scan(space_index, fd, child, depth + 1,
                              promising || ! strcmp(item->d_name, "PROMISING"), remaining);
      }
    }
    else if (promising && S_ISREG(st.st_mode)) {
      PromisingPathHint hint = {0};
      if (! promising_route_parse_name(item->d_name, &hint.identity)
          || snprintf(hint.path, sizeof(hint.path), "%s/%s",
                      promising_route_spaces[space_index].root, child) >= (int)sizeof(hint.path)) {
        continue;
      }
      MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
      promising_route_seed_member(&hint.identity, item->d_name + 85, true);
      uint32_t free_slot = promising_route_capacity();
      bool existing = false;
      for (uint32_t i = 0; i < promising_route_capacity(); i++) {
        if (promising_route_hints[i].valid && ! strcmp(promising_route_hints[i].path, hint.path)) {
          existing = true;
        }
        if (! promising_route_hints[i].valid && free_slot == promising_route_capacity()) {
          free_slot = i;
        }
      }
      if (! existing && free_slot < promising_route_capacity() && promising_route_serial != UINT64_MAX) {
        hint.valid = true;
        hint.namespace_index = space_index;
        hint.serial = promising_route_serial++;
        promising_route_hints[free_slot] = hint;
      }
      MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
    }
  }
  closedir(dir);
}

static void promising_route_seed(uint32_t space_index) {
  PROMISING_ROUTE_HOOK("seed-start", promising_route_spaces[space_index].root);
  int fd = open(promising_route_spaces[space_index].root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd >= 0) {
    uint32_t remaining = PROMISING_ROUTE_SCAN_LIMIT;
    promising_route_scan(space_index, fd, "", 0, false, &remaining);
  }
}

// Cache eviction must not make an old completed pair undiscoverable. Visit at
// most the ordinary scan budget, sharing the request's payload-proof budget.
// The raw name hash is only a filter; bytes and every physical slot still prove
// equivalence. No pending stage or filename alone authorizes reuse.
static bool promising_route_scan_old(PromisingRouteRequest *request, BlockVector *b,
                                    int directory, const char *relative, uint32_t depth,
                                    bool promising, uint32_t *remaining,
                                    PromisingPathHint *hint, PromisingRouteProof *proof) {
  DIR *dir = fdopendir(directory);
  if (! dir) {
    close(directory);
    return false;
  }
  bool found = false;
  struct dirent *item;
  while (*remaining && request->verify_attempts < PROMISING_ROUTE_VERIFY_LIMIT
         && (item = readdir(dir))) {
    (*remaining)--;
    if (! strcmp(item->d_name, ".") || ! strcmp(item->d_name, "..")) {
      continue;
    }
    PromisingIdentity name_identity;
    const bool name_matches = promising && promising_route_parse_name(item->d_name, &name_identity)
        && promising_route_same_name(&name_identity, &request->identity)
        && ! memcmp(item->d_name + 85, request->raw_filename_hash, SHA256_DIGEST_LENGTH * 2);
#ifdef DT_REG
    // Unknown d_type must still be statted: it may be a directory to traverse.
    if (item->d_type == DT_REG && ! name_matches) {
      continue;
    }
#endif
    char child[PATH_MAX];
    if (snprintf(child, sizeof(child), "%s%s%s", relative, relative[0] ? "/" : "",
                 item->d_name) >= (int)sizeof(child)) {
      continue;
    }
    struct stat st;
    if (fstatat(dirfd(dir), item->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      continue;
    }
    if (S_ISDIR(st.st_mode) && depth < 3
        && (depth == 0 || promising || ! strcmp(item->d_name, "PROMISING"))) {
      int fd = openat(dirfd(dir), item->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (fd >= 0) {
        found = promising_route_scan_old(request, b, fd, child, depth + 1,
                    promising || ! strcmp(item->d_name, "PROMISING"), remaining, hint, proof);
      }
    }
    else if (promising && S_ISREG(st.st_mode)) {
      memset(hint, 0, sizeof(*hint));
      if (! name_matches || snprintf(hint->path, sizeof(hint->path), "%s/%s", request->space.root,
                       child) >= (int)sizeof(hint->path)) {
        continue;
      }
      request->verify_attempts++;
      PROMISING_ROUTE_HOOK("old-proof", hint->path);
      found = promising_route_verify(&request->space, hint, b, &request->identity, proof)
          && proof->complete && proof->metadata;
    }
    if (found) {
      break;
    }
  }
  closedir(dir);
  return found;
}

// Called and returned with the routing lock held. Old sidecars are usable only
// in the initial restored namespace, never in an unrelated image/root or fresh
// run. A canonical retry cannot restart this scan or reset either work budget.
static bool promising_route_find_old(PromisingRouteRequest *request, BlockVector *b,
                                    char *path, char *stage, FilePublicationReservation *reservation) {
  if (request->old_scan_started || request->verify_attempts >= PROMISING_ROUTE_VERIFY_LIMIT
      || ! promising_route_restored_valid || ! request->raw_filename_hash[0]
      || ! promising_route_same_namespace(&request->space, &promising_route_initial_space)
      || ! promising_route_seed_member(&request->identity, request->raw_filename_hash, false)) {
    return false;
  }
  request->old_scan_started = true;
  PromisingPathHint hint = {0};
  PromisingRouteProof proof;
  PromisingNamespace current;
  uint32_t remaining = PROMISING_ROUTE_SCAN_LIMIT;
  MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
  int fd = open(request->space.root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  bool verified = fd >= 0 && promising_route_scan_old(request, b, fd, "", 0, false,
                                                    &remaining, &hint, &proof);
  if (verified) {
    PROMISING_ROUTE_HOOK("old-verified", hint.path);
  }
  bool current_space = verified && promising_route_namespace(&current)
      && promising_route_same_namespace(&request->space, &current);
  MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
  if (current_space) {
    *reservation = filemirror_reserve_output(hint.path, PROMISING, stage);
    if (*reservation == FILE_PUBLICATION_RESERVED
        || (*reservation == FILE_PUBLICATION_COMMITTED
            && promising_route_recheck(&request->space, &hint, &proof))) {
      strcpy(path, hint.path);
      return true;
    }
  }
  return false;
}

// Returns with the routing lock held, including on miss. The caller performs
// normal naming/reservation and association invalidation before unlocking.
static bool promising_route_find(PromisingRouteRequest *request, BlockVector *b,
                                  char *path, char *stage, FilePublicationReservation *reservation) {
  MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
  if (! request->valid) {
    return false;
  }
  for (uint32_t i = 0; i < promising_route_space_count; i++) {
    if (promising_route_same_namespace(&request->space, &promising_route_spaces[i])) {
      request->namespace_index = (int32_t)i;
      break;
    }
  }
  if (request->namespace_index < 0) {
    if (promising_route_space_count == PROMISING_ROUTE_NAMESPACES) {
      return false;
    }
    request->namespace_index = (int32_t)promising_route_space_count++;
    request->space.scan_allowed = promising_route_restored_valid
        && promising_route_same_namespace(&request->space, &promising_route_initial_space);
    promising_route_spaces[request->namespace_index] = request->space;
  }
  PromisingNamespace *space = &promising_route_spaces[request->namespace_index];
  if (space->scan_allowed && ! space->scan_started) {
    space->scan_started = true;
    MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
    promising_route_seed((uint32_t)request->namespace_index);
    MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
    space->scan_complete = true;
    pthread_cond_broadcast(&promising_route_seed_done);
  }
  // No typed/legacy naming lock has been acquired. cond_wait releases the
  // routing mutex so the seed owner can insert hints and finish its bounded scan.
  while (space->scan_allowed && ! space->scan_complete) {
    PROMISING_ROUTE_HOOK("seed-wait", space->root);
    MUTEX_ERROR_CHECK(pthread_cond_wait(&promising_route_seed_done, &promising_route_mutex),
                      __LINE__, __FILE__);
  }
  uint32_t attempts = request->verify_attempts;
  const uint32_t capacity = promising_route_capacity();
  // Advisory first pass only: known identities and matching raw filename hashes.
  // Other restored hints remain eligible in the second pass with the SAME cap.
  for (uint32_t visit = 0; visit < 2 * capacity && attempts < PROMISING_ROUTE_VERIFY_LIMIT; visit++) {
    // Seed-observed exact names outrank generic same-UUID guesses after eviction.
    if (visit == capacity) {
      if (promising_route_find_old(request, b, path, stage, reservation)) {
        return true;
      }
      attempts = request->verify_attempts;
    }
    const uint32_t i = visit < capacity ? visit : visit - capacity;
    PromisingPathHint *entry = &promising_route_hints[i];
    if (! entry->valid || entry->namespace_index != (uint32_t)request->namespace_index
        || ! promising_route_same_name(&entry->identity, &request->identity)
        || (entry->known && ! promising_route_same_identity(&entry->identity, &request->identity))) {
      continue;
    }
    const char *name = strrchr(entry->path, '/');
    const bool preferred = entry->known
        || (request->raw_filename_hash[0] && name && strlen(name + 1) >= 149
            && ! memcmp(name + 1 + 85, request->raw_filename_hash, SHA256_DIGEST_LENGTH * 2));
    if (preferred != (visit < capacity)) {
      continue;
    }
    for (uint32_t retry = 0; retry < 3 && attempts < PROMISING_ROUTE_VERIFY_LIMIT; retry++) {
      PromisingPathHint hint = *entry;
      PromisingRouteProof proof;
      attempts++;
      request->verify_attempts = attempts;
      MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
      bool verified = promising_route_verify(space, &hint, b, &request->identity, &proof);
      if (verified) {
        PROMISING_ROUTE_HOOK(proof.complete ? "complete-verified" : "pending-verified", hint.path);
      }
      PromisingNamespace current;
      bool current_space = promising_route_namespace(&current)
          && promising_route_same_namespace(space, &current);
      MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
      if (! current_space || ! entry->valid || entry->serial != hint.serial) {
        break;
      }
      if (! verified) {
        if (hint.owned_stage) {
          continue;
        }
        break;
      }
      *reservation = filemirror_reserve_output(hint.path, PROMISING, stage);
      if (*reservation == FILE_PUBLICATION_IN_PROGRESS) {
        PROMISING_ROUTE_HOOK("pending-reserved", hint.path);
      }
      if (*reservation == FILE_PUBLICATION_RESERVED
          || (*reservation == FILE_PUBLICATION_COMMITTED && proof.complete
              && promising_route_recheck(space, &hint, &proof))
          || (*reservation == FILE_PUBLICATION_IN_PROGRESS && ! proof.complete && hint.owned_stage
              && promising_route_recheck(space, &hint, &proof))) {
        strcpy(path, hint.path);
        return true;
      }
      if (! hint.owned_stage || (*reservation != FILE_PUBLICATION_COMMITTED
                               && *reservation != FILE_PUBLICATION_IN_PROGRESS)) {
        break;
      }
      // A missing stage can be the owner handing off to the committed pair.
      // Retry only this owned association, with the same global verification cap.
    }
  }
  return promising_route_find_old(request, b, path, stage, reservation);
}

// Old invocation sidecars do not attest image identity. This cache-independent
// fallback is limited to the fresh directory and image selected at startup.
static bool promising_route_current_invocation(const PromisingNamespace *space) {
  struct stat directory;
  return promising_route_initial_valid
      && promising_route_same_namespace(space, &promising_route_initial_space)
      && ! strcmp(scalpel_state.output_directory, promising_route_initial_directory)
      && lstat(promising_route_initial_directory, &directory) == 0
      && S_ISDIR(directory.st_mode)
      && directory.st_dev == promising_route_initial_directory_stat.st_dev
      && directory.st_ino == promising_route_initial_directory_stat.st_ino;
}

// Called with only the routing lock held, after a canonical name-only snapshot.
// Read just that completed pair outside locks. An unknown pending owner never
// proves equivalence. Return with the routing lock held, as ordinary lookup does.
static bool promising_route_find_canonical(PromisingRouteRequest *request, CarveInfo *candidate,
                                          BlockVector *b, const char *type, char *path,
                                          char *stage, FilePublicationReservation *reservation) {
  if (! scalpel_state.write_blockvectors || request->verify_attempts >= PROMISING_ROUTE_VERIFY_LIMIT
      || strlen(path) >= PATH_MAX - (sizeof(".BLOCKVECTOR.txt") - 1)) {
    return false;
  }
  PromisingNamespace space, current;
  PromisingIdentity identity;
  PromisingPathHint hint = {0};
  PromisingRouteProof proof;
  const uint64_t serial = promising_route_serial;
  strcpy(hint.path, path);
  MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
  bool eligible = promising_route_namespace(&space) && promising_route_current_invocation(&space);
  if (eligible) {
    int fd = promising_route_open(&space, path);
    eligible = fd >= 0;
    if (fd >= 0) {
      close(fd);
    }
  }
  if (eligible && request->valid) {
    eligible = promising_route_same_namespace(&space, &request->space);
    identity = request->identity;
  }
  else if (eligible) {
    eligible = promising_route_identity(candidate, b, type, &identity);
  }
  bool verified = false;
  if (eligible) {
    request->verify_attempts++;
    PROMISING_ROUTE_HOOK("canonical-proof", path);
    verified = promising_route_verify(&space, &hint, b, &identity, &proof)
        && proof.complete && proof.metadata;
    if (verified) {
      PROMISING_ROUTE_HOOK("canonical-verified", path);
    }
  }
  bool current_space = verified && promising_route_namespace(&current)
      && promising_route_same_namespace(&space, &current)
      && promising_route_current_invocation(&current);
  MUTEX_ERROR_CHECK(pthread_mutex_lock(&promising_route_mutex), __LINE__, __FILE__);
  if (current_space) {
    *reservation = filemirror_reserve_output(path, PROMISING, stage);
    if (*reservation == FILE_PUBLICATION_RESERVED
        || (*reservation == FILE_PUBLICATION_COMMITTED && promising_route_recheck(&space, &hint, &proof))) {
      return true;
    }
  }
  // A publisher can register an owned stage while the canonical proof is
  // unlocked. Revisit new hints once, retaining the request's verification cap.
  if (request->valid && serial != promising_route_serial
      && request->verify_attempts < PROMISING_ROUTE_VERIFY_LIMIT) {
    MUTEX_ERROR_CHECK(pthread_mutex_unlock(&promising_route_mutex), __LINE__, __FILE__);
    return promising_route_find(request, b, path, stage, reservation);
  }
  return false;
}

// Called under the routing lock after EVERY successful PROMISING reservation,
// even if hashing/admission failed. Reusing a path revokes older associations.
static void promising_route_reserved(const PromisingRouteRequest *request, const char *path, const char *stage) {
  for (uint32_t i = 0; i < promising_route_capacity(); i++) {
    if (promising_route_hints[i].valid && ! strcmp(promising_route_hints[i].path, path)) {
      promising_route_hints[i].valid = false;
    }
  }
  if (! request->valid || request->namespace_index < 0 || ! promising_route_capacity()
      || promising_route_serial == UINT64_MAX) {
    return;
  }
  struct stat st;
  const char *name = strrchr(stage, '/');
  if (! name || strlen(name + 1) >= sizeof(promising_route_hints[0].stage_name)
      || lstat(stage, &st) != 0 || ! S_ISREG(st.st_mode)) {
    return;
  }
  uint32_t slot = promising_route_capacity();
  for (uint32_t i = 0; i < promising_route_capacity(); i++) {
    if (! promising_route_hints[i].valid) {
      slot = i;
      break;
    }
  }
  if (slot == promising_route_capacity()) {
    slot = promising_route_replace++ % promising_route_capacity();
  }
  PromisingPathHint *entry = &promising_route_hints[slot];
  memset(entry, 0, sizeof(*entry));
  entry->identity = request->identity;
  strcpy(entry->path, path);
  strcpy(entry->stage_name, name + 1);
  entry->stage_device = st.st_dev;
  entry->stage_inode = st.st_ino;
  entry->serial = promising_route_serial++;
  entry->namespace_index = (uint32_t)request->namespace_index;
  entry->valid = entry->known = entry->owned_stage = true;
}

// Called only after verified routing missed, under the routing/naming locks.
// An occupied name is not proof of equivalent physical provenance. Preserve it
// and reserve a fresh suffix even when optional hashing/indexing is unavailable.
// The nonce is not a digest or a deduplication key; restored hints still require
// ordinary payload/sidecar verification. Writer reservation owns every stage.
static FilePublicationReservation promising_route_reserve_new(char *path, char *stage) {
  // Reject before reserving a stage if the optional sidecar would be truncated.
  size_t path_limit = PATH_MAX;
  if (scalpel_state.write_blockvectors) {
    path_limit -= sizeof(".BLOCKVECTOR.txt") - 1;
  }
  if (strlen(path) >= path_limit) {
    errno = ENAMETOOLONG;
    return FILE_PUBLICATION_ERROR;
  }
  FilePublicationReservation result = filemirror_reserve_output(path, PROMISING, stage);
  if (result == FILE_PUBLICATION_RESERVED || result == FILE_PUBLICATION_ERROR) {
    return result;
  }
  char original[PATH_MAX];
  strcpy(original, path);
  const char *extension = strrchr(original, '.');
  const char *slash = strrchr(original, '/');
  if (! extension || (slash && extension < slash)) {
    errno = EINVAL;
    return FILE_PUBLICATION_ERROR;
  }
  for (uint32_t attempt = 0; attempt < 8; attempt++) {
    uuid_t nonce;
    char hex[33];
    uuid_generate_random(nonce);
    sprinthex(hex, (char *)nonce, sizeof(nonce), false);
    int length = snprintf(path, PATH_MAX, "%.*s-P%s%s", (int)(extension - original), original, hex, extension);
    if (length < 0 || (size_t)length >= path_limit) {
      errno = ENAMETOOLONG;
      return FILE_PUBLICATION_ERROR;
    }
    result = filemirror_reserve_output(path, PROMISING, stage);
    if (result == FILE_PUBLICATION_RESERVED || result == FILE_PUBLICATION_ERROR) {
      return result;
    }
  }
  // Never silently discard a distinct interpretation when retries are exhausted.
  errno = EEXIST;
  return FILE_PUBLICATION_ERROR;
}

#endif
