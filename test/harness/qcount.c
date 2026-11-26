#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTSZ (1 << 18)
static uint64_t ht_k[HTSZ];
static uint32_t ht_v[HTSZ];

static void ht_put(uint64_t k, uint32_t v) {
    uint32_t i = (uint32_t)((k >> 4) ^ (k >> 19)) & (HTSZ - 1);
    while (ht_k[i] && ht_k[i] != k) i = (i + 1) & (HTSZ - 1);
    ht_k[i] = k; ht_v[i] = v;
}
static uint32_t ht_get(uint64_t k) {
    uint32_t i = (uint32_t)((k >> 4) ^ (k >> 19)) & (HTSZ - 1);
    while (ht_k[i] && ht_k[i] != k) i = (i + 1) & (HTSZ - 1);
    return ht_v[i];
}

int main(int argc, char **argv) {
    uint32_t mark_pc = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 16) : 0;
    static char buf[1024];
    int in_asm = 0;
    uint32_t cur_n = 0;
    uint64_t total = 0;
    while (fgets(buf, sizeof(buf), stdin)) {
        if (buf[0] == 'T' && memcmp(buf, "Trace ", 6) == 0) {
            char *p = strchr(buf + 6, ':');
            if (!p) continue;
            uint64_t host = strtoull(p + 2, &p, 16);
            p = strchr(p, '/');
            if (!p) continue;
            uint32_t pc = (uint32_t)strtoul(p + 1, NULL, 16);
            if (in_asm) { ht_put(host, cur_n); in_asm = 0; }
            if (pc == mark_pc) printf("@mark %llu\n", (unsigned long long)total);
            total += ht_get(host);
        } else if (buf[0] == '0' && buf[1] == 'x') {
            in_asm = 1;
            cur_n++;
        } else if (buf[0] == 'I' && buf[1] == 'N' && buf[2] == ':') {
            in_asm = 0;
            cur_n = 0;
        }
    }
    printf("instructions=%llu\n", (unsigned long long)total);
    return 0;
}
