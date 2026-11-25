#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.

#AC_PREREQ([2.69])
#AC_INIT([scalpel],[3.6.9],[golden@cct.lsu.edu])
AC_INIT([foo], m4_bregexp(m4_quote(m4_include([src/scalpelv.h])), [[0-9]+\.[0-9]+\.[0-9]+], [\&]))


AC_MSG_NOTICE([scalpel3 version is $PACKAGE_VERSION])
AC_MSG_NOTICE([Using library path $LDFLAGS])

: ${CFLAGS=""}
AC_CONFIG_SRCDIR([src])
AM_INIT_AUTOMAKE([subdir-objects])
AC_CONFIG_MACRO_DIRS([m4])
AC_CANONICAL_HOST
AC_ARG_VAR([MACOSX_DEPLOYMENT_TARGET], [minimum macOS version for dependencies and all Scalpel3 targets])
AS_CASE([$host_os], [darwin*], [
  AS_IF([test -z "$MACOSX_DEPLOYMENT_TARGET"], [
    MACOSX_DEPLOYMENT_TARGET=`sw_vers -productVersion` ||
      AC_MSG_ERROR([cannot determine the macOS deployment target; set MACOSX_DEPLOYMENT_TARGET explicitly])
  ])
  AS_CASE([$MACOSX_DEPLOYMENT_TARGET],
    [""|*[[!0-9.]]*|.*|*.|*..*|*.*.*.*],
    [AC_MSG_ERROR([MACOSX_DEPLOYMENT_TARGET must be a numeric version such as 27.0.1])])
  for scalpel_flag in $CPPFLAGS $CFLAGS $CXXFLAGS $LDFLAGS; do
    AS_CASE([$scalpel_flag], [-mmacosx-version-min=*], [
      AS_IF([test "x$scalpel_flag" != "x-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"],
        [AC_MSG_ERROR([conflicting $scalpel_flag; set MACOSX_DEPLOYMENT_TARGET consistently and rebuild dependencies when changing it])])
    ])
  done
  # An export in init_scalpel3.sh cannot survive a later shell's make invocation.
  # Persist the target in both languages and link flags, including helper tools.
  CFLAGS="$CFLAGS -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
  CXXFLAGS="${CXXFLAGS--g -O2} -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
  LDFLAGS="$LDFLAGS -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
  export MACOSX_DEPLOYMENT_TARGET
  AC_MSG_NOTICE([macOS deployment target: $MACOSX_DEPLOYMENT_TARGET (saved for subsequent builds)])
])
LT_INIT
#AC_CONFIG_HEADERS([config.h])
AC_PROG_INSTALL
AC_SYS_LARGEFILE

# Checks for programs.
AC_PROG_CC
AC_PROG_CXX

# scalpel3 and the ONNX Runtime C++ API require C++17.
CXXFLAGS="$CXXFLAGS -std=c++17"

AC_CHECK_PROG([gettext],[gettext],[yes],[no])
AM_CONDITIONAL([FOUND_GETTEXT], [test "x$gettext" = xyes])
AM_COND_IF([FOUND_GETTEXT],,[AC_MSG_ERROR([scalpel3 requires 'gettext'.])])

AC_PROG_CC
AC_CHECK_PROG([xmlto],[xmlto],[yes],[no])
AM_CONDITIONAL([FOUND_XMLTO], [test "x$xmlto" = xyes])
AM_COND_IF([FOUND_XMLTO],,[AC_MSG_ERROR([scalpel3 requires 'xmlto'.])])

AC_PROG_CC
AC_CHECK_PROG([pkg_config],[pkg-config],[yes],[no])
AM_CONDITIONAL([FOUND_PKGCONFIG], [test "x$pkg_config" = xyes])
AM_COND_IF([FOUND_PKGCONFIG],,[AC_MSG_ERROR([scalpel3 requires 'pkg-config'.])])


# ---- FUSE (blockmapfs)
PKG_PROG_PKG_CONFIG

PKG_CHECK_MODULES([FUSE], [fuse3 >= 3.0], [have_fuse3=yes], [have_fuse3=no])
AM_CONDITIONAL([HAVE_FUSE3], [test "x$have_fuse3" = "xyes"])

AC_SUBST([FUSE_CFLAGS])
AC_SUBST([FUSE_LIBS])

# MPI compiler (required for hpcscalpel3)
# AC_ARG_VAR allows MPICC to be set via environment
AC_ARG_VAR([MPICC], [MPI C compiler (defaults to mpicc if not set)])
# Only search PATH if MPICC wasn't already provided
if test -z "$MPICC"; then
  AC_CHECK_PROG([MPICC], [mpicc], [mpicc], [])
fi
AS_IF([test -n "$MPICC"], [have_mpi=yes], [have_mpi=no])
AM_CONDITIONAL([HAVE_MPI], [test "x$have_mpi" = "xyes"])
AC_SUBST([MPICC])

# Extract MPI compile flags so gcc can find MPI headers for hpcscalpel3;
# linking uses @MPICC@ directly via hpcscalpel3_LINK in Makefile.am.
MPI_CFLAGS=""
if test "x$have_mpi" = "xyes"; then
    # OpenMPI
    MPI_CFLAGS=`$MPICC --showme:compile 2>/dev/null`
    # MPICH (newer)
    test -z "$MPI_CFLAGS" && \
        MPI_CFLAGS=`$MPICC -compile-info 2>/dev/null | sed 's/^[[^ ]]* //'`
    # MPICH (older) / Intel MPI
    test -z "$MPI_CFLAGS" && \
        MPI_CFLAGS=`$MPICC -compile_info 2>/dev/null | sed 's/^[[^ ]]* //'`
    AC_MSG_NOTICE([MPI compile flags: $MPI_CFLAGS])
fi
AC_SUBST([MPI_CFLAGS])

# SDL2 (required for diskviz)
PKG_CHECK_MODULES([SDL2], [sdl2], [], [AC_MSG_ERROR([diskviz requires SDL2. Install libsdl2-dev.])])
PKG_CHECK_MODULES([SDL2_IMAGE], [SDL2_image], [], [AC_MSG_ERROR([diskviz requires SDL2_image. Install libsdl2-image-dev.])])
PKG_CHECK_MODULES([SDL2_TTF], [SDL2_ttf], [], [AC_MSG_ERROR([diskviz requires SDL2_ttf. Install libsdl2-ttf-dev.])])

# Checks for libraries.
AC_CHECK_LIB([m], [fabs])
AC_CHECK_LIB([ssl], [OPENSSL_init_ssl], [], [AC_MSG_ERROR(scalpel3 requires 'libssl'.)])
AC_CHECK_LIB([crypto], [CRYPTO_new_ex_data], [], [AC_MSG_ERROR([scalpel3 requires 'libcrypto'.])])
AC_CHECK_LIB([z], [compress2], [], [AC_MSG_ERROR([scalpel3 requires a libz-compatible 'zlib-ng'.])])
AC_SEARCH_LIBS([jpeg_finish_decompress], [jpegturbo turbojpeg jpeg], [], [AC_MSG_ERROR(scalpel3 requires 'libjpeg-turbo'.)])
AC_CHECK_LIB([png], [png_set_mem_fn], [], [AC_MSG_ERROR(scalpel3 requires 'libpng'.)])
AC_CHECK_HEADER([tiffio.h], [], [AC_MSG_ERROR([scalpel3 requires the libtiff development headers.])])
AC_CHECK_LIB([tiff], [TIFFClientOpenExt], [], [AC_MSG_ERROR([scalpel3 requires libtiff with per-handle error reporting.])])
AC_CHECK_FUNCS([TIFFOpenOptionsSetMaxCumulatedMemAlloc], [],
  [AC_MSG_ERROR([scalpel3 requires libtiff 4.6.1 or later with cumulative allocation limits.])])
AC_CHECK_LIB([pcre2-8], [pcre2_match_8], [], [AC_MSG_ERROR(scalpel3 requires 'libpcre2'.)])
AC_CHECK_LIB([pthread], [pthread_create], [], [AC_MSG_ERROR(scalpel3 requires 'libpthread'.)])
AC_CHECK_LIB([dl], [dlclose], [], [AC_MSG_ERROR(scalpel3 requires 'libdl'.)])
AC_CHECK_LIB([elf], [elf_begin], [], [AC_MSG_ERROR(scalpel3 requires 'libelf'.)])
AC_CHECK_LIB([backtrace], [backtrace_create_state], [], [AC_MSG_ERROR(scalpel3 requires 'libbacktrace'.)])
AC_CHECK_LIB([mpg123], [mpg123_format], [], [AC_MSG_ERROR(scalpel3 requires 'mpg123'.)])

# Optional for existing installations; the normal setup script requires it.
AC_ARG_WITH([faad],
  [AS_HELP_STRING([--with-faad=auto|yes|no], [AAC-LC validation using FAAD2 (default: auto)])],
  [with_faad="$withval"], [with_faad=auto])
AS_CASE([$with_faad], [auto|yes|no], [],
  [AC_MSG_ERROR([--with-faad must be auto, yes, or no])])
have_faad=no
AS_IF([test "x$with_faad" != xno], [
  AC_CHECK_HEADER([neaacdec.h], [
    AC_CHECK_LIB([faad], [NeAACDecDecode], [
      scalpel_save_LIBS="$LIBS"
      LIBS="-lfaad $LIBS"
      AC_MSG_CHECKING([whether FAAD reports encoded AAC channel counts accurately])
      AC_RUN_IFELSE([AC_LANG_SOURCE([[
#include "$srcdir/src/faad_validation_probe.c"
      ]])], [have_faad=yes], [have_faad=no], [have_faad=no])
      AC_MSG_RESULT([$have_faad])
      AS_IF([test "x$have_faad" = xyes], [
        AC_DEFINE([HAVE_LIBFAAD], [1], [Use FAAD2 for MOV/MP4 AAC-LC validation])
      ], [LIBS="$scalpel_save_LIBS"])
    ])
  ])
])
AS_IF([test "x$have_faad" = xyes], [
  AC_MSG_NOTICE([MOV/MP4 AAC-LC validation: enabled (FAAD2)])
], [
  AS_IF([test "x$with_faad" = xyes], [
    AC_MSG_ERROR([AAC-LC validation requires FAAD2 with accurate encoded-channel reporting (2.11.4 or a compatible backport). The linked library is missing, unsuitable, or could not run the probe. Run init_scalpel3.sh, or build a private library with python3 src/faad_setup.py --prefix /path/to/faad and prepend its include/lib paths when configuring.])
  ])
  AC_MSG_WARN([MOV/MP4 AAC-LC payload validation is disabled; unsupported audio retains conservative recovery. FAAD2 2.11.4 or a compatible backport must pass the channel-reporting probe. See src/faad_setup.py, then rerun configure --with-faad=yes.])
])

AC_CHECK_LIB([archive], [archive_read_open_memory], [], [AC_MSG_ERROR(scalpel3 requires 'libarchive'.)])

# A stock playback decoder is not a substitute for the guarded private codec.
AC_ARG_WITH([heic],
  [AS_HELP_STRING([--with-heic=PREFIX|no], [private guarded HEIC codec prefix (default: no)])],
  [with_heic="$withval"], [with_heic=no])
AS_IF([test "x$with_heic" != xno], [
  AS_IF([test "x$with_heic" = xyes || test ! -f "$with_heic/lib/libscalpel_heic.a"],
    [AC_MSG_ERROR([--with-heic requires a private prefix created by src/heic_setup.py])])
  AS_CASE([$with_heic], [*\ *|*\"*|*\\*],
    [AC_MSG_ERROR([The HEIC prefix must not contain spaces, quotes or backslashes])])
  CPPFLAGS="-I$with_heic/include $CPPFLAGS"
  LIBS="$with_heic/lib/libscalpel_heic.a $LIBS"
  AC_LANG_PUSH([C++])
  AC_MSG_CHECKING([whether the private HEIC codec enforces its guard interface])
  AC_RUN_IFELSE([AC_LANG_SOURCE([[
#include "$srcdir/src/heic_codec_probe.c"
  ]])], [heic_guard_ok=yes], [heic_guard_ok=no], [heic_guard_ok=no])
  AC_MSG_RESULT([$heic_guard_ok])
  AC_LANG_POP([C++])
  AS_IF([test "x$heic_guard_ok" != xyes],
    [AC_MSG_ERROR([The private HEIC codec guard probe failed; stock libde265/libheif is not accepted])])
  AC_DEFINE([HAVE_SCALPEL_HEIC_DECODER], [1], [Use the private guarded HEIC decoder])
])

AC_CHECK_LIB([sqlite3], [sqlite3_deserialize], [], [AC_MSG_ERROR(scalpel3 requires 'libsqlite3'.)])
AC_CHECK_LIB([bz2], [BZ2_bzDecompressInit], [], [AC_MSG_ERROR(scalpel3 requires 'libbz2'.)])
AC_CHECK_LIB([lzma], [lzma_raw_decoder], [], [AC_MSG_ERROR(scalpel3 requires 'liblzma'.)])
AC_CHECK_LIB([zstd], [ZSTD_createDStream], [], [AC_MSG_ERROR(scalpel3 requires 'libzstd'.)])
AC_CHECK_LIB([pocketfft_mdct], [pfft_mdctf_init], [], [AC_MSG_ERROR(error compiling pocketfft_mdct.cpp)])

# ---- ONNX Runtime (required for ELF ONNX inference)
AC_ARG_WITH([cuda-major],
  [AS_HELP_STRING([--with-cuda-major=12|13|0], [CUDA major required by the selected ONNX Runtime (0: unspecified)])],
  [case "$withval" in
     0|12|13) AC_DEFINE_UNQUOTED([SCALPEL3_CUDA_MAJOR], [$withval], [CUDA major required by ONNX Runtime]) ;;
     *) AC_MSG_ERROR([--with-cuda-major must be 12, 13, or 0]) ;;
   esac])
AC_ARG_WITH([scalpel3-cuda-runtime],
  [AS_HELP_STRING([--with-scalpel3-cuda-runtime=PATH|system], [private CUDA library tree, or the system loader])],
  [AS_CASE([$withval], [*\"*|*\\*], [AC_MSG_ERROR([CUDA runtime path cannot contain quotes or backslashes])])
   AC_DEFINE_UNQUOTED([SCALPEL3_CUDA_RUNTIME_DIR], ["$withval"], [Default CUDA library tree])])

AC_LANG_PUSH([C++])
AC_CHECK_HEADER([onnxruntime_cxx_api.h], [],
  [AC_MSG_ERROR([scalpel3 requires ONNX Runtime headers (onnxruntime_cxx_api.h). Install ORT and ensure CPPFLAGS includes -I/path/to/onnxruntime/include])])
AC_LANG_POP([C++])

saved_LIBS="$LIBS"
AC_CHECK_LIB([onnxruntime], [OrtGetApiBase], [],
  [AC_MSG_ERROR([scalpel3 requires libonnxruntime. Install ORT and ensure LDFLAGS/LIBS include it.])])
LIBS="$saved_LIBS"


# Checks for header files.
AC_CHECK_HEADERS([ctype.h sys/stat.h fcntl.h limits.h stddef.h stdlib.h string.h sys/ioctl.h sys/mount.h sys/param.h sys/time.h time.h sys/timeb.h unistd.h sys/file.h errno.h stdarg.h stdint.h math.h stdbool.h pthread.h inttypes.h stdatomic.h locale.h openssl/sha.h sys/socket.h sys/un.h execinfo.h backtrace.h pcre2.h sqlite3.h])

# Checks for typedefs, structures, and compiler characteristics.
AC_HEADER_STDBOOL
AC_C_INLINE
AC_TYPE_MODE_T
AC_TYPE_OFF_T
AC_TYPE_PID_T
AC_TYPE_SIZE_T

# Checks for library functions.
AC_FUNC_LSTAT_FOLLOWS_SLASHED_SYMLINK
AC_FUNC_FSEEKO
#AC_FUNC_MALLOC
#AC_FUNC_MMAP
#AC_FUNC_REALLOC
AC_CHECK_FUNCS([bzero gettimeofday mkdir realpath regcomp strchr strdup strerror strncasecmp strtoul strtoull memset clock_gettime])

AC_CONFIG_FILES([Makefile src/Makefile man/Makefile])

AC_OUTPUT
