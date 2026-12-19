#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

int main(int argc, char **argv) {
  void *h = dlopen("/system/lib64/libfec.so", RTLD_NOW);
  if (!h) { printf("dlopen fail: %s\n", dlerror()); return 1; }
  int (*verify)(const uint8_t*, size_t, const char* const*, void*) =
      dlsym(h, "avb_vbmeta_image_verify");
  printf("verify=%p\n", verify);
  if (!verify) return 1;
  for (int i = 1; i < argc; i++) {
    FILE *f = fopen(argv[i], "rb");
    if (!f) { printf("%s open fail\n", argv[i]); continue; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(sz);
    fread(buf, 1, sz, f); fclose(f);
    long alg = -1;
    int r = verify(buf, sz, NULL, &alg);
    printf("%s size=%ld verify=%d out_alg=%ld\n", argv[i], sz, r, alg);
    free(buf);
  }
  return 0;
}
