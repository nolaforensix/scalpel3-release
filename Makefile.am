#CC=clang
AM_CFLAGS = -Wextra -Wall -O2
ACLOCAL_AMFLAGS = -I m4
SUBDIRS=src man
MAKEFLAGS="-j 12"
EXTRA_DIST = LICENSE.md THIRD_PARTY_NOTICES src/onnx_install.py src/onnx_install_probe.cpp \
             src/faad_setup.py src/faad_validation_probe.c \
             src/heic_setup.py src/heic_codec_probe.c src/heic_codec.patch
