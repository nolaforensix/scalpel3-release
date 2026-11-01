// SPDX-License-Identifier: GPL-3.0-only
// Internal crash reporting, included only by util.c.
#ifndef SCALPEL_CRASH_REPORT_H
#define SCALPEL_CRASH_REPORT_H

#include <dlfcn.h>
#include <sys/ucontext.h>
#if defined(__APPLE__) && defined(__aarch64__)
#include <mach/arm/thread_status.h>
#endif

typedef struct {
  char text[65536];
  size_t length;
  uint32_t frames;
  bool truncated;
  bool missing_symbols;
  bool lookup_called;
  uintptr_t fault_pc;
} CrashReport;

static int crash_stderr_fd = -1;
static int crash_null_fd = -1;
static int crash_directory_fd = -1;
static int crash_fallback_fd = -1;
static char crash_filename[64];
static char crash_path[PATH_MAX];
static char crash_fallback_path[PATH_MAX];
static bool crash_color;
static bool crash_reporting_initialized;
static atomic_flag crash_in_progress = ATOMIC_FLAG_INIT;
static _Thread_local volatile sig_atomic_t crash_this_thread;
static _Thread_local uintptr_t crash_fault_pc;
static CrashReport fatal_report;
static const char crash_truncated[] = "\n[Backtrace truncated at the reporting limit.]\n";
static const char crash_not_saved[] = "Crash report was not saved; retain this terminal output.\n";
static const char crash_banner[] = "\n\n\n"
  "* * * * * * * * * * * * * * * * * * * * * * * * * * *\n"
  "* * * * * * * * * * * * * * * * * * * * * * * * * * *\n";

static void crash_text(CrashReport *report, const char *text);
static void crash_column(CrashReport *report, const char *text, size_t width);
static void crash_table_header(CrashReport *report);
static void crash_number(CrashReport *report, uint64_t number, uint32_t base);
static const char *crash_basename(const char *path);
static bool crash_write(int fd, const char *text, size_t length);
static bool crash_save_report(CrashReport *report, int directory_fd, const char *path);
static bool crash_join_path(char *path, size_t size, const char *directory);
static int bt_full_callback(void *data, uintptr_t pc, const char *pathname,
                            int line_number, const char *function);
static int crash_warm_callback(void *data, uintptr_t pc, const char *file,
                               int line, const char *function);
static void crash_warm_error(void *data, const char *message, int error_number);
static bool crash_action_matches(const struct sigaction *action);
static void crash_handler_setup_error(const char *operation, int sig);
static void crash_signal_handler(int sig, siginfo_t *info, void *context);
static uintptr_t crash_context_pc(void *context);
static int crash_lookup_callback(void *data, uintptr_t pc, const char *file,
                                 int line, const char *function);
static int crash_simple_callback(void *data, uintptr_t pc);
static void crash_symbolize_pc(CrashReport *report, uintptr_t pc);
static void crash_collect_frames(CrashReport *report);

// Compare only portable flags; platforms may add private flags to sigaction.
static bool crash_action_matches(const struct sigaction *action) {
  if ((action->sa_flags & SA_RESETHAND)
      || ! (action->sa_flags & SA_SIGINFO)
      || ! (action->sa_flags & SA_NODEFER)
      || action->sa_sigaction != crash_signal_handler) {
    return false;
  }
  for (int sig = 1; sig < NSIG; sig++) {
    if (sigismember(&action->sa_mask, sig) == 1) {
      return false;
    }
  }
  return true;
}

static void crash_handler_setup_error(const char *operation, int sig) {
  lock_fprintf(stderr, "ERROR: could not %s crash handler for signal %d: %s. Aborting.\n",
               operation, sig, strerror(errno));
  exit(EXIT_FAILURE);
}

// Call only after synchronous library setup/inference has returned. CoreML's
// lazy compiler replaces fatal handlers, even after initial session creation.
// Do not chain through its fatal handler: it may reset dispositions before ours.
// A disabled reporter stays disabled, and checkpoint/control signals are untouched.
void restore_crash_handlers(const char *phase) {
  if (! crash_reporting_initialized) {
    return;
  }
  const int signals[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT};
  struct sigaction action = {0};
  bool restored = false;

  action.sa_sigaction = crash_signal_handler;
  action.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigemptyset(&action.sa_mask);
  for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
    struct sigaction current;
    if (sigaction(signals[i], NULL, &current) < 0) {
      crash_handler_setup_error("inspect", signals[i]);
    }
    if (! crash_action_matches(&current)) {
      restored = true;
    }
    // Darwin can hide SA_RESETHAND on readback. Matching pointers/flags do not
    // prove persistence; explicitly clear one-shot behavior at every handoff.
    if (sigaction(signals[i], &action, NULL) < 0) {
      crash_handler_setup_error("install", signals[i]);
    }
  }
  for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
    struct sigaction current;
    if (sigaction(signals[i], NULL, &current) < 0) {
      crash_handler_setup_error("verify", signals[i]);
    }
    if (! crash_action_matches(&current)) {
      errno = EBUSY;
      crash_handler_setup_error("retain", signals[i]);
    }
  }
  if (restored && phase) {
    lock_fprintf(stdout, "Crash reporting: restored fatal-signal handlers after %s.\n", phase);
  }
}

// Formatting uses bounded storage, not stdio or the normal logging mutex.
static void crash_text(CrashReport *report, const char *text) {
  if (! text) {
    return;
  }
  for (size_t i = 0; text[i]; i++) {
    if (report->length == sizeof(report->text)) {
      report->truncated = true;
      return;
    }
    report->text[report->length++] = text[i];
  }
}

// Match the original minimum-width columns without stdio in the fatal path.
static void crash_column(CrashReport *report, const char *text, size_t width) {
  const char *value = text && *text ? text : "(unknown)";
  size_t length = 0;
  while (length < width && value[length]) {
    length++;
  }
  while (length++ < width) {
    crash_text(report, " ");
  }
  crash_text(report, value);
}

static void crash_table_header(CrashReport *report) {
  crash_text(report, "Backtrace:\n\n");
  crash_column(report, "Source file", 25);
  crash_text(report, "\t");
  crash_column(report, "Function", 40);
  crash_text(report, "\t\tLine\tAddress\n");
  crash_column(report, "-----------", 25);
  crash_text(report, "\t");
  crash_column(report, "--------", 40);
  crash_text(report, "\t\t----\t-------\n");
}

static void crash_number(CrashReport *report, uint64_t number, uint32_t base) {
  char digits[32];
  size_t length = 0;
  do {
    digits[length++] = "0123456789abcdef"[number % base];
    number /= base;
  } while (number);
  while (length) {
    char digit[2] = {digits[--length], 0};
    crash_text(report, digit);
  }
}

static const char *crash_basename(const char *path) {
  const char *name = path;
  if (path) {
    for (; *path; path++) {
      if (*path == '/') {
        name = path + 1;
      }
    }
  }
  return name && *name ? name : "unknown";
}

static bool crash_write(int fd, const char *text, size_t length) {
  while (length) {
    ssize_t written = write(fd, text, length);
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      return false;
    }
    text += written;
    length -= (size_t)written;
  }
  return true;
}

// Leave existing files untouched and keep a partial report if a write fails.
static bool crash_save_report(CrashReport *report, int directory_fd, const char *path) {
  if (directory_fd < 0) {
    return false;
  }
  int fd = openat(directory_fd, crash_filename,
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    return false;
  }
  size_t previous_length = report->length;
  bool previous_truncated = report->truncated;
  crash_text(report, "Report file: ");
  crash_text(report, path);
  crash_text(report, "\n");
  bool saved = crash_write(fd, report->text, report->length);
  if (saved && report->truncated) {
    saved = crash_write(fd, crash_truncated, sizeof(crash_truncated) - 1);
  }
  if (close(fd) < 0) {
    saved = false;
  }
  if (! saved) {
    report->length = previous_length;
    report->truncated = previous_truncated;
  }
  return saved;
}

// Used only during normal initialization, never from the signal handler.
static bool crash_join_path(char *path, size_t size, const char *directory) {
  size_t length = strlen(directory);
  const char *separator = length && directory[length - 1] == '/' ? "" : "/";
  int written = snprintf(path, size, "%s%s%s", directory, separator, crash_filename);
  return written >= 0 && (size_t)written < size;
}

static int bt_full_callback(void *data, uintptr_t pc, const char *pathname,
                            int line_number, const char *function) {
  CrashReport *report = data;
  if (function && (! strcmp(function, "crash_signal_handler")
                   || ! strcmp(function, "crash_collect_frames")
                   || ! strcmp(function, "sigsegv_signal_handler") || ! strcmp(function, "crash")
                   || ! strcmp(function, "generate_backtrace") || ! strcmp(function, "handle_error"))) {
    return 0;
  }
  // Symbolization is best effort, just as libbacktrace itself is in a fatal handler.
  // The loader can identify library symbols even without source-level DWARF.
  Dl_info module = {0};
  bool located = dladdr((const void *)pc, &module) != 0;
  const char *name = function && *function ? function : module.dli_sname;
  // Hide only named signal trampolines, not unresolved PCs or library frames.
  if (name && (! strcmp(name, "_sigtramp") || ! strcmp(name, "__restore_rt")
               || ! strcmp(name, "__restore") || ! strcmp(name, "__kernel_rt_sigreturn")
               || ! strcmp(name, "__kernel_sigreturn") || ! strcmp(name, "__vdso_rt_sigreturn"))) {
    return 0;
  }
  if (report->frames == 64 || report->truncated) {
    report->truncated = true;
    return 1;
  }
  report->frames++;
  crash_column(report, pathname && *pathname ? crash_basename(pathname) : NULL, 25);
  crash_text(report, "\t");
  crash_column(report, name, 40);
  crash_text(report, "\t\t");
  uint32_t line = line_number > 0 ? (uint32_t)line_number : 0;
  uint32_t digits = 1;
  for (uint32_t n = line; n >= 10; n /= 10) {
    digits++;
  }
  while (digits++ < 4) {
    crash_text(report, " ");
  }
  crash_number(report, line, 10);
  crash_text(report, "\t0x");
  crash_number(report, pc, 16);
  if (located) {
    crash_text(report, " (");
    crash_text(report, crash_basename(module.dli_fname));
    crash_text(report, " +0x");
    crash_number(report, pc - (uintptr_t)module.dli_fbase, 16);
    crash_text(report, ")");
  }
  crash_text(report, "\n");
  if (! name || ! *name) {
    report->missing_symbols = true;
  }
  return 0;
}

void bt_error_callback(void *data, const char *message, int error_number) {
  CrashReport *report = data;
  if (report) {
    if (! report->missing_symbols) {
      crash_text(report, "  Symbolization: ");
      crash_text(report, message ? message : "unavailable");
      crash_text(report, "\n");
    }
    report->missing_symbols = true;
  }
  else {
    lock_fprintf(stderr, "Backtrace initialization: %s (error %d).\n",
                 message ? message : "unavailable", error_number);
  }
}

// Keep unwinding independent of debug lookup: Mach-O's no-debug callback may
// report only an error, without ever returning the frame's address to us.
static int crash_lookup_callback(void *data, uintptr_t pc, const char *file,
                                 int line, const char *function) {
  CrashReport *report = data;
  report->lookup_called = true;
  return bt_full_callback(data, pc, file, line, function);
}

static void crash_symbolize_pc(CrashReport *report, uintptr_t pc) {
  if (! pc || pc == UINTPTR_MAX) {
    return;
  }
  report->lookup_called = false;
  if (bt_state) {
    backtrace_pcinfo(bt_state, pc, crash_lookup_callback, bt_error_callback, report);
  }
  if (! report->lookup_called) {
    bt_full_callback(report, pc, NULL, 0, NULL);
  }
}

static int crash_simple_callback(void *data, uintptr_t pc) {
  CrashReport *report = data;
  // libbacktrace may subtract one from a saved instruction pointer. The exact
  // fault instruction has already been emitted from the OS signal context.
  if (! report->fault_pc || (pc != report->fault_pc && pc != report->fault_pc - 1)) {
    crash_symbolize_pc(report, pc);
  }
  return report->truncated || report->frames >= 64;
}

static void crash_collect_frames(CrashReport *report) {
  crash_symbolize_pc(report, report->fault_pc);
  backtrace_simple(bt_state, 0, crash_simple_callback, bt_error_callback, report);
}

static uintptr_t crash_context_pc(void *context) {
  if (! context) {
    return 0;
  }
  const ucontext_t *saved = context;
#if defined(__APPLE__) && defined(__aarch64__)
  return saved->uc_mcontext ? (uintptr_t)arm_thread_state64_get_pc(saved->uc_mcontext->__ss) : 0;
#elif defined(__APPLE__) && defined(__x86_64__)
  return saved->uc_mcontext ? (uintptr_t)saved->uc_mcontext->__ss.__rip : 0;
#elif defined(__linux__) && defined(__x86_64__) && defined(REG_RIP)
  return (uintptr_t)saved->uc_mcontext.gregs[REG_RIP];
#elif defined(__linux__) && defined(__aarch64__)
  return (uintptr_t)saved->uc_mcontext.pc;
#else
  (void)saved;
  return 0;
#endif
}

static void crash_signal_handler(int sig, siginfo_t *info, void *context) {
  (void)info;
  if (! crash_this_thread) {
    crash_fault_pc = crash_context_pc(context);
  }
  sigsegv_signal_handler(sig);
}

static int crash_warm_callback(void *data, uintptr_t pc, const char *file,
                               int line, const char *function) {
  (void)data;
  (void)pc;
  (void)file;
  (void)line;
  (void)function;
  return 0;
}

static void crash_warm_error(void *data, const char *message, int error_number) {
  (void)data;
  (void)message;
  (void)error_number;
}

// Prepare descriptors and debug lookup before any worker can crash. No fatal
// path takes printf_is_available or a FILE lock, including during process exit.
void initialize_crash_reporting(void) {
  crash_stderr_fd = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3);
  crash_null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
  crash_color = isatty(STDERR_FILENO);
  if (crash_stderr_fd < 0 || crash_null_fd < 0) {
    lock_fprintf(stderr, "Warning: crash-report output isolation is unavailable.\n");
  }
  snprintf(crash_filename, sizeof(crash_filename), "crash-%ld.txt", (long)getpid());
  crash_fallback_fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  char directory[PATH_MAX];
  if (! getcwd(directory, sizeof(directory))
      || ! crash_join_path(crash_fallback_path, sizeof(crash_fallback_path), directory)) {
    snprintf(crash_fallback_path, sizeof(crash_fallback_path),
              "%s (startup working directory)", crash_filename);
  }
  bt_state = backtrace_create_state(NULL, 1, bt_error_callback, NULL);
  if (bt_state) {
    backtrace_full(bt_state, 0, crash_warm_callback, crash_warm_error, NULL);
  }
  Dl_info module;
  (void)dladdr((const void *)initialize_crash_reporting, &module);
  crash_reporting_initialized = true;
  restore_crash_handlers(NULL);
}

// Retain the invocation directory itself, not a path to reopen after a crash.
void set_crash_report_directory(const char *directory) {
  int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    lock_fprintf(stderr, "Warning: crash reports cannot be saved in %s: %s; "
                         "the startup working directory will be tried instead.\n", directory, strerror(errno));
    return;
  }
  char path[PATH_MAX];
  if (! crash_join_path(path, sizeof(path), directory)) {
    close(fd);
    return;
  }
  if (crash_directory_fd >= 0) {
    close(crash_directory_fd);
  }
  memcpy(crash_path, path, strlen(path) + 1);
  crash_directory_fd = fd;
}

void generate_backtrace(void) {
  CrashReport report = {0};
  crash_text(&report, crash_banner);
  crash_table_header(&report);
  crash_collect_frames(&report);
  MUTEX_ERROR_CHECK(pthread_mutex_lock(&printf_is_available), __LINE__, __FILE__);
  if (isatty(STDERR_FILENO)) {
    crash_write(STDERR_FILENO, BLUE, strlen(BLUE));
  }
  crash_write(STDERR_FILENO, report.text, report.length);
  if (isatty(STDERR_FILENO)) {
    crash_write(STDERR_FILENO, BLACK, strlen(BLACK));
  }
  MUTEX_ERROR_CHECK(pthread_mutex_unlock(&printf_is_available), __LINE__, __FILE__);
}

void sigsegv_signal_handler(int sig) {
  if (crash_this_thread) {
    static const char failed[] = "\nCrash symbolization failed; terminating without a second backtrace.\n";
    int fd = crash_stderr_fd >= 0 ? crash_stderr_fd : STDERR_FILENO;
    crash_write(fd, fatal_report.text, fatal_report.length);
    crash_write(fd, failed, sizeof(failed) - 1);
    _exit(255);
  }
  crash_this_thread = 1;
  if (atomic_flag_test_and_set(&crash_in_progress)) {
    // Another crashing thread owns the report; let it finish before process exit.
    for (;;) {
      pause();
    }
  }

  // Suppress all ordinary output, including direct writes from third-party code.
  // The preserved descriptor still reaches the original stderr destination.
  if (crash_stderr_fd >= 0 && crash_null_fd >= 0) {
    dup2(crash_null_fd, STDOUT_FILENO);
    dup2(crash_null_fd, STDERR_FILENO);
  }
  int terminal = crash_stderr_fd >= 0 ? crash_stderr_fd : STDERR_FILENO;
  const char *name = sig == SIGSEGV ? "SIGSEGV" : sig == SIGBUS ? "SIGBUS" :
                     sig == SIGILL ? "SIGILL" : sig == SIGFPE ? "SIGFPE" :
                     sig == SIGABRT ? "SIGABRT" : "fatal signal";
  CrashReport *report = &fatal_report;
  report->fault_pc = crash_fault_pc;
  crash_text(report, crash_banner);
  crash_text(report, "\nscalpel3 is crashing and trying hard to create a backtrace, "
                    "but this may fail.\n"
                    "Additionally, the backtrace may be interspersed with other output "
                    "as scalpel3 shuts down.\n"
                    "Please report the backtrace information, which appears in red text,"
                    " to the authors via\n"
                    "email to golden@cct.lsu.edu.\n\n");
  crash_table_header(report);
  crash_collect_frames(report);
  if (! report->frames) {
    crash_text(report, "  No stack frames could be recovered.\n");
  }
  if (report->missing_symbols) {
    crash_text(report, "\nSome symbols are unavailable; retain this executable and its debug symbols.\n");
  }
  crash_text(report, "\nscalpel3 v" SCALPEL_VERSION ", signal ");
  crash_text(report, name);
  crash_text(report, ".\n");
  bool saved = crash_save_report(report, crash_directory_fd, crash_path);
  if (! saved) {
    if (crash_directory_fd >= 0) {
      crash_text(report, "Warning: could not save a complete crash report in the invocation "
                         "output directory; trying the startup working directory.\n");
    }
    saved = crash_save_report(report, crash_fallback_fd, crash_fallback_path);
  }
  if (! saved && ! report->truncated) {
    crash_text(report, crash_not_saved);
  }
  if (crash_color) {
    crash_write(terminal, RED, strlen(RED));
  }
  crash_write(terminal, report->text, report->length);
  if (report->truncated) {
    crash_write(terminal, crash_truncated, sizeof(crash_truncated) - 1);
    if (! saved) {
      crash_write(terminal, crash_not_saved, sizeof(crash_not_saved) - 1);
    }
  }
  if (crash_color) {
    crash_write(terminal, BLACK, strlen(BLACK));
  }
  // Do not flush worker stdio buffers or run exit handlers in a damaged process.
  _exit(255);
}

#endif
