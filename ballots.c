#include "ballots.h"

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir(p, 0755)
#endif

static const char *DATA_DIR = "data";
static const char *BALLOTS_CSV = "data/ballots.csv";

static int ensure_dir(const char *path) {
    MKDIR(path); // ignore if exists
    return 1;
}

static int file_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

const char *ballots_csv_path(void) { return BALLOTS_CSV; }

int ballots_init(void) {
    ensure_dir(DATA_DIR);
    if (!file_exists(BALLOTS_CSV)) {
        FILE *f = fopen(BALLOTS_CSV, "wb");
        if (!f) return 0;
        fputs("token_hex,choice,pubkey_b64,sig_b64\n", f);
        fclose(f);
    }
    return 1;
}

int ballots_append(const char *token_hex, const char *choice, const char *pubkey_b64, const char *sig_b64) {
    if (!ballots_init()) return 0;
    FILE *f = fopen(BALLOTS_CSV, "ab");
    if (!f) return 0;
    fprintf(f, "%s,%s,%s,%s\n", token_hex, choice, pubkey_b64, sig_b64);
    fclose(f);
    return 1;
}
