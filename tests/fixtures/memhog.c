#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    size_t mb = 16;
    size_t bytes;
    char *buf;

    if (argc > 1) {
        mb = (size_t)strtoull(argv[1], NULL, 10);
    }

    bytes = mb * 1024ULL * 1024ULL;
    buf = malloc(bytes);
    if (buf == NULL) {
        perror("malloc");
        return 2;
    }

    memset(buf, 0xAB, bytes);
    puts("allocated");
    fflush(stdout);
    free(buf);
    return 0;
}
