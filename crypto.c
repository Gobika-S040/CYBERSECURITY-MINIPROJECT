#include "crypto.h"

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static void openssl_init_once(void) {
    static int inited = 0;
    if (!inited) {
        OpenSSL_add_all_algorithms();
        ERR_load_crypto_strings();
        inited = 1;
    }
}

static EVP_PKEY *ed25519_generate_key(void) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!pctx) return NULL;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return NULL; }
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) { EVP_PKEY_CTX_free(pctx); return NULL; }
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

static int write_private_key_pem(const char *path, EVP_PKEY *pkey) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    int ok = PEM_write_PrivateKey(f, pkey, NULL, NULL, 0, NULL, NULL);
    fclose(f);
    return ok ? 1 : 0;
}

static char *pubkey_to_b64(EVP_PKEY *pkey) {
    size_t len = 0;
    if (EVP_PKEY_get_raw_public_key(pkey, NULL, &len) <= 0) return NULL;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return NULL;
    if (EVP_PKEY_get_raw_public_key(pkey, buf, &len) <= 0) { free(buf); return NULL; }

    char *out_b64 = NULL;
    if (!base64_encode(buf, len, &out_b64)) { free(buf); return NULL; }
    free(buf);
    return out_b64;
}

int ed25519_generate_keypair_pem(const char *priv_pem_path, char **pubkey_b64_out) {
    openssl_init_once();
    EVP_PKEY *pkey = ed25519_generate_key();
    if (!pkey) return 0;
    if (!write_private_key_pem(priv_pem_path, pkey)) { EVP_PKEY_free(pkey); return 0; }
    char *b64 = pubkey_to_b64(pkey);
    EVP_PKEY_free(pkey);
    if (!b64) return 0;
    *pubkey_b64_out = b64;
    return 1;
}

int ed25519_load_pubkey_b64_from_priv_pem(const char *priv_pem_path, char **pubkey_b64_out) {
    openssl_init_once();
    FILE *f = fopen(priv_pem_path, "rb");
    if (!f) return 0;
    EVP_PKEY *pkey = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    if (!pkey) return 0;
    char *b64 = pubkey_to_b64(pkey);
    EVP_PKEY_free(pkey);
    if (!b64) return 0;
    *pubkey_b64_out = b64;
    return 1;
}

static EVP_PKEY *load_privkey(const char *priv_pem_path) {
    FILE *f = fopen(priv_pem_path, "rb");
    if (!f) return NULL;
    EVP_PKEY *pkey = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    return pkey;
}

int ed25519_sign_b64(const char *priv_pem_path, const uint8_t *msg, size_t msg_len, char **sig_b64_out) {
    openssl_init_once();
    EVP_PKEY *pkey = load_privkey(priv_pem_path);
    if (!pkey) return 0;

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) { EVP_PKEY_free(pkey); return 0; }

    size_t siglen = 0;
    if (EVP_DigestSignInit(mdctx, NULL, NULL, NULL, pkey) <= 0) { EVP_MD_CTX_free(mdctx); EVP_PKEY_free(pkey); return 0; }
    if (EVP_DigestSign(mdctx, NULL, &siglen, msg, msg_len) <= 0) { EVP_MD_CTX_free(mdctx); EVP_PKEY_free(pkey); return 0; }
    uint8_t *sig = (uint8_t *)malloc(siglen);
    if (!sig) { EVP_MD_CTX_free(mdctx); EVP_PKEY_free(pkey); return 0; }
    if (EVP_DigestSign(mdctx, sig, &siglen, msg, msg_len) <= 0) { free(sig); EVP_MD_CTX_free(mdctx); EVP_PKEY_free(pkey); return 0; }

    char *out = NULL;
    if (!base64_encode(sig, siglen, &out)) { free(sig); EVP_MD_CTX_free(mdctx); EVP_PKEY_free(pkey); return 0; }
    free(sig);
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    *sig_b64_out = out;
    return 1;
}

int ed25519_verify_b64(const char *pubkey_b64, const uint8_t *msg, size_t msg_len, const char *sig_b64) {
    openssl_init_once();
    uint8_t *pub = NULL; size_t publen = 0;
    if (!base64_decode(pubkey_b64, &pub, &publen)) return 0;
    uint8_t *sig = NULL; size_t siglen = 0;
    if (!base64_decode(sig_b64, &sig, &siglen)) { free(pub); return 0; }

    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, publen);
    free(pub);
    if (!pkey) { free(sig); return 0; }

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) { EVP_PKEY_free(pkey); free(sig); return 0; }

    int ok = 0;
    if (EVP_DigestVerifyInit(mdctx, NULL, NULL, NULL, pkey) <= 0) goto end;
    if (EVP_DigestVerify(mdctx, sig, siglen, msg, msg_len) == 1) ok = 1;
end:
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    free(sig);
    return ok;
}

int sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    if (!SHA256(data, len, hash)) return 0;
    static const char *hex = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        out_hex[i*2] = hex[(hash[i] >> 4) & 0xF];
        out_hex[i*2+1] = hex[hash[i] & 0xF];
    }
    out_hex[64] = '\0';
    return 1;
}

int random_bytes(uint8_t *buf, size_t len) {
    openssl_init_once();
    return RAND_bytes(buf, (int)len) == 1 ? 1 : 0;
}

int base64_encode(const uint8_t *in, size_t in_len, char **out_b64) {
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *mem = BIO_new(BIO_s_mem());
    BIO *chain = BIO_push(b64, mem);
    if (BIO_write(chain, in, (int)in_len) <= 0) { BIO_free_all(chain); return 0; }
    if (BIO_flush(chain) <= 0) { BIO_free_all(chain); return 0; }
    BUF_MEM *bptr = NULL;
    BIO_get_mem_ptr(chain, &bptr);
    char *out = (char *)malloc(bptr->length + 1);
    if (!out) { BIO_free_all(chain); return 0; }
    memcpy(out, bptr->data, bptr->length);
    out[bptr->length] = '\0';
    BIO_free_all(chain);
    *out_b64 = out;
    return 1;
}

int base64_decode(const char *in_b64, uint8_t **out, size_t *out_len) {
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *mem = BIO_new_mem_buf(in_b64, (int)strlen(in_b64));
    BIO *chain = BIO_push(b64, mem);
    size_t maxlen = (strlen(in_b64) * 3) / 4 + 4;
    uint8_t *buf = (uint8_t *)malloc(maxlen);
    if (!buf) { BIO_free_all(chain); return 0; }
    int n = BIO_read(chain, buf, (int)maxlen);
    BIO_free_all(chain);
    if (n <= 0) { free(buf); return 0; }
    *out = buf;
    *out_len = (size_t)n;
    return 1;
}
