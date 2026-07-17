#include "sample.h"
#include <string.h>

void unsafe_copy(char *destination, const char *source) {
    strcpy(destination, source);
}

int safe_copy(char *destination, size_t capacity, const char *source) {
    size_t length = strlen(source);
    if (capacity == 0 || length >= capacity) {
        return -1;
    }
    memcpy(destination, source, length + 1);
    return 0;
}
