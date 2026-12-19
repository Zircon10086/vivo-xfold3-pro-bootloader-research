#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dlfcn.h>

int main(int argc, char **argv) {
  void *h = dlopen("/system/lib64/libfec.so", RTLD_NOW);
  if (!h) { printf("dlopen fail: %s\n", dlerror()); return 1; }
  int (*fec_open)(void **out, const char *path, int a, int b, int c) = dlsym(h, "fec_open");
  int (*fec_meta)(void *handle, void *meta) = dlsym(h, "fec_verity_get_metadata");
  int (*fec_ecc)(void *handle, void *meta) = dlsym(h, "fec_ecc_get_metadata");
  printf("fec_open=%p fec_meta=%p fec_ecc=%p\n", fec_open, fec_meta, fec_ecc);
  for (int i = 1; i < argc; i++) {
    void *handle = 0;
    int r = fec_open(&handle, argv[i], 0, 0x100, 2);
    printf("== %s fec_open=%d handle=%p\n", argv[i], r, handle);
    if (handle) {
      unsigned char *p = (unsigned char *)handle;
      for (int off = 0; off <= 0xc0; off += 8) {
        uint64_t q = 0; memcpy(&q, p + off, 8);
        if (off == 0x28) printf("  +0x28(lo)=%d hi=0x%x\n", *(int*)(p+0x28), *(int*)(p+0x2c));
        if (off == 0x78 || off == 0x68 || off == 0x80 || off == 0x88 || off == 0x90 || off == 0x98 || off == 0xa0 || off == 0xa8 || off == 0xb0 || off == 0xb8 || off == 0xc0 || off == 0x20 || off == 0x10 || off == 8)
          printf("  +0x%02x = 0x%016llx (bytes %02x %02x %02x %02x)\n", off, (unsigned long long)q, p[off],p[off+1],p[off+2],p[off+3]);
      }
      unsigned char meta[0x400]; memset(meta, 0, sizeof(meta));
      int mr = fec_meta ? fec_meta(handle, meta) : -999;
      printf("  fec_meta=%d meta0=%u meta[0..7]=%02x%02x%02x%02x%02x%02x%02x%02x\n", mr, meta[0], meta[0],meta[1],meta[2],meta[3],meta[4],meta[5],meta[6],meta[7]);
    }
  }
  return 0;
}
