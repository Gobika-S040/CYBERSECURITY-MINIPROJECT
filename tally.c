#include "tally.h"
#include "crypto.h"
#include "ballots.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *choice;
    int count;
} Count;

static char *dupstr(const char *s){
#ifdef _WIN32
    return _strdup(s);
#else
    return strdup(s);
#endif
}

static int read_file_all(const char *path, unsigned char **out, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return 0; }
    unsigned char *buf = (unsigned char *)malloc((size_t)n);
    if (!buf) { fclose(f); return 0; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 0; }
    fclose(f);
    *out = buf; *out_len = (size_t)n; return 1;
}

static void write_log_hash(void) {
    const char *path = ballots_csv_path();
    unsigned char *buf = NULL; size_t len = 0;
    if (!read_file_all(path, &buf, &len)) return;
    char hex[65];
    if (!sha256_hex(buf, len, hex)) { free(buf); return; }
    free(buf);
    FILE *f = fopen("data/log.sha256", "wb");
    if (!f) return;
    fprintf(f, "%s  ballots.csv\n", hex);
    fclose(f);
}

int tally_run(void) {
    const char *path = ballots_csv_path();
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "No ballots file found.\n"); return 0; }
    char line[8192];
    // header
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }

    // storage for tokens and counts (simple dynamic arrays)
    char **seen_tokens = NULL; size_t seen_n = 0, seen_cap = 0;
    Count *counts = NULL; size_t cnt_n = 0, cnt_cap = 0;

    int valid_count = 0; int invalid_count = 0; int dup_count = 0;

    while (fgets(line, sizeof(line), f)) {
        // token_hex,choice,pubkey_b64,sig_b64
        char *p = dupstr(line);
        char *save = NULL;
#ifdef _WIN32
        char *tok = strtok_s(p, ",\n", &save);
        char *choice = strtok_s(NULL, ",\n", &save);
        char *pubb64 = strtok_s(NULL, ",\n", &save);
        char *sigb64 = strtok_s(NULL, ",\n", &save);
#else
        char *tok = strtok_r(p, ",\n", &save);
        char *choice = strtok_r(NULL, ",\n", &save);
        char *pubb64 = strtok_r(NULL, ",\n", &save);
        char *sigb64 = strtok_r(NULL, ",\n", &save);
#endif
        if (!tok || !choice || !pubb64 || !sigb64) { free(p); continue; }

        // Check duplicate token
        int is_dup = 0;
        for (size_t i = 0; i < seen_n; ++i) { if (strcmp(seen_tokens[i], tok) == 0) { is_dup = 1; break; } }
        if (is_dup) { dup_count++; free(p); continue; }

        // verify signature over "token,choice"
        char msg[4096];
        snprintf(msg, sizeof(msg), "%s,%s", tok, choice);
        if (!ed25519_verify_b64(pubb64, (const unsigned char*)msg, strlen(msg), sigb64)) {
            invalid_count++; free(p); continue;
        }

        // mark token as seen
        if (seen_n == seen_cap) { seen_cap = seen_cap ? seen_cap * 2 : 16; seen_tokens = (char**)realloc(seen_tokens, seen_cap * sizeof(char*)); }
        seen_tokens[seen_n++] = dupstr(tok);

        // increment count for choice
        size_t i; for (i = 0; i < cnt_n; ++i) { if (strcmp(counts[i].choice, choice) == 0) { counts[i].count++; break; } }
        if (i == cnt_n) {
            if (cnt_n == cnt_cap) { cnt_cap = cnt_cap ? cnt_cap * 2 : 8; counts = (Count*)realloc(counts, cnt_cap * sizeof(Count)); }
            counts[cnt_n].choice = dupstr(choice);
            counts[cnt_n].count = 1;
            cnt_n++;
        }
        valid_count++;
        free(p);
    }
    fclose(f);

    // write tally.csv
    FILE *tf = fopen("data/tally.csv", "wb");
    if (tf) {
        fputs("choice,count\n", tf);
        for (size_t i = 0; i < cnt_n; ++i) {
            fprintf(tf, "%s,%d\n", counts[i].choice, counts[i].count);
        }
        fclose(tf);
    }

    // write log hash
    write_log_hash();

    // print summary
    printf("Valid ballots: %d\n", valid_count);
    printf("Invalid signatures: %d\n", invalid_count);
    printf("Duplicate tokens ignored: %d\n", dup_count);
    for (size_t i = 0; i < cnt_n; ++i) {
        printf("%s: %d\n", counts[i].choice, counts[i].count);
    }

    // free
    for (size_t i = 0; i < seen_n; ++i) free(seen_tokens[i]);
    free(seen_tokens);
    for (size_t i = 0; i < cnt_n; ++i) free(counts[i].choice);
    free(counts);

    return 1;
}
