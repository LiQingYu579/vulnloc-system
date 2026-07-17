#include <string.h>
#include <stdlib.h>

void unsafe_examples(char *dst, const char *src) {
  // ruleid: vulnloc.c.security.dangerous-strcpy
  strcpy(dst, src);
  // ruleid: vulnloc.c.security.dangerous-gets
  gets(dst);
  // ruleid: vulnloc.c.security.dangerous-system
  system(src);
}

int safe_add(int a, int b) {
  // ok: vulnloc.c.security.dangerous-strcpy
  // ok: vulnloc.c.security.dangerous-gets
  // ok: vulnloc.c.security.dangerous-system
  return a + b;
}
