#include "registry.h"
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir(p, 0755)
#endif

static const char *DATA_DIR = "data";
static const char *KEYS_DIR = "data/keys";
static const char *REGISTRY_CSV = "data/registry.csv";

static int ensure_dir(const char *path) {
    if (MKDIR(path) == 0) return 1;
    if (errno == EEXIST) return 1;
    return 0;
}

const char *registry_registry_csv_path(void) { return REGISTRY_CSV; }
const char *registry_keys_dir(void) { return KEYS_DIR; }

static int file_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fclose(f);
    return 1;
}

int registry_init(void) {
    ensure_dir(DATA_DIR);
    ensure_dir(KEYS_DIR);
    if (!file_exists(REGISTRY_CSV)) {
        FILE *f = fopen(REGISTRY_CSV, "wb");
        if (!f) return 0;
        fputs("name,pubkey_b64,token_hex,priv_pem\n", f);
        fclose(f);
    }
    return 1;
}

static void to_hex(const uint8_t *in, size_t len, char *out_hex) {
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i*2] = hex[(in[i] >> 4) & 0xF];
        out_hex[i*2+1] = hex[in[i] & 0xF];
    }
    out_hex[len*2] = '\0';
}

int registry_register_voter(const char *name, char **out_token_hex, char **out_pubkey_b64, char **out_priv_pem_path) {
    if (!name) return 0;
    if (!registry_init()) return 0;

    // Generate token (16 bytes -> 32 hex)
    uint8_t tok[16];
    if (!random_bytes(tok, sizeof(tok))) return 0;
    char *token_hex = (char *)malloc(33);
    if (!token_hex) return 0;
    to_hex(tok, sizeof(tok), token_hex);

    // Create PEM path
    char pem_path[512];
    snprintf(pem_path, sizeof(pem_path), "%s/%s_ed25519.pem", KEYS_DIR, name);

    // Generate keypair (writes PEM) and get pubkey b64
    char *pubkey_b64 = NULL;
    if (!ed25519_generate_keypair_pem(pem_path, &pubkey_b64)) { free(token_hex); return 0; }

    // Append to registry CSV
    FILE *f = fopen(REGISTRY_CSV, "ab");
    if (!f) { free(token_hex); free(pubkey_b64); return 0; }
    fprintf(f, "%s,%s,%s,%s\n", name, pubkey_b64, token_hex, pem_path);
    fclose(f);

    if (out_token_hex) *out_token_hex = token_hex; else free(token_hex);
    if (out_pubkey_b64) *out_pubkey_b64 = pubkey_b64; else free(pubkey_b64);
    if (out_priv_pem_path) *out_priv_pem_path = _strdup(pem_path);
    return 1;
}

int registry_lookup_pubkey_b64_by_name(const char *name, char **out_pubkey_b64) {
    if (!name || !out_pubkey_b64) return 0;
    if (!file_exists(REGISTRY_CSV)) return 0;
    FILE *f = fopen(REGISTRY_CSV, "rb");
    if (!f) return 0;
    char line[4096];
    // skip header
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    while (fgets(line, sizeof(line), f)) {
        // name,pubkey_b64,token_hex,priv_pem
        char *p = _strdup(line);
        char *save = NULL;
        char *col_name = strtok_s(p, ",\n", &save);
        char *col_pub = strtok_s(NULL, ",\n", &save);
        if (col_name && col_pub && strcmp(col_name, name) == 0) {
            *out_pubkey_b64 = _strdup(col_pub);
            free(p);
            fclose(f);
            return 1;
        }
        free(p);
    }
    fclose(f);
    return 0;
}

int registry_lookup_priv_pem_by_name(const char *name, char **out_priv_pem_path) {
    if (!name || !out_priv_pem_path) return 0;
    if (!file_exists(REGISTRY_CSV)) return 0;
    FILE *f = fopen(REGISTRY_CSV, "rb");
    if (!f) return 0;
    char line[4096];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    while (fgets(line, sizeof(line), f)) {
        // name,pubkey_b64,token_hex,priv_pem
        char *p = _strdup(line);
        char *save = NULL;
        char *col_name = strtok_s(p, ",\n", &save);
        (void)strtok_s(NULL, ",\n", &save); // skip pub
        (void)strtok_s(NULL, ",\n", &save); // skip token
        char *col_priv = strtok_s(NULL, ",\n", &save);
        if (col_name && col_priv && strcmp(col_name, name) == 0) {
            *out_priv_pem_path = _strdup(col_priv);
            free(p);
            fclose(f);
            return 1;
        }
        free(p);
    }
    fclose(f);
    return 0;
}
