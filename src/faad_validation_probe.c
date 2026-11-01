// Verify that FAAD reports encoded channels rather than implicitly upmixing
// mono. Playback success alone is not sufficient for payload validation.
#include <neaacdec.h>
#include <stddef.h>

static int check_channels(unsigned char *frame, unsigned long length,
                          unsigned char expected);

static int check_channels(unsigned char *frame, unsigned long length,
                          unsigned char expected) {
  unsigned char asc[] = {0x12, 0x08}; // AAC-LC, 44100 Hz, declared mono.
  NeAACDecHandle decoder = NeAACDecOpen();
  if (!decoder) {
    return 1;
  }
  NeAACDecConfigurationPtr config = NeAACDecGetCurrentConfiguration(decoder);
  config->outputFormat = FAAD_FMT_FLOAT;
  config->downMatrix = 0;
  config->dontUpSampleImplicitSBR = 1;
  unsigned long rate = 0;
  unsigned char channels = 0;
  int failed = !NeAACDecSetConfiguration(decoder, config)
      || NeAACDecInit2(decoder, asc, sizeof(asc), &rate, &channels) != 0
      || rate != 44100 || channels != 1;
  for (unsigned int i = 0; !failed && i < 2; i++) {
    NeAACDecFrameInfo info = {0};
    void *pcm = NeAACDecDecode(decoder, &info, frame, length);
    failed = !pcm || info.error || info.bytesconsumed != length
        || info.channels != expected || info.samplerate != 44100
        || info.object_type != LC || info.sbr != NO_SBR || info.ps
        || info.header_type != RAW
        || info.samples != (i == 0 ? 0 : 1024U * expected);
  }
  NeAACDecClose(decoder);
  return failed;
}

int main(void) {
  // Silent single-channel elements, followed by ID_END and byte alignment.
  unsigned char mono[] = {0x00, 0xc8, 0x00, 0x07};
  unsigned char two_channels[] = {0x00, 0xc8, 0x00, 0x00, 0x16, 0x40, 0x00, 0x38};
  return check_channels(mono, sizeof(mono), 1)
      || check_channels(two_channels, sizeof(two_channels), 2);
}
