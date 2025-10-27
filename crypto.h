#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

// Ed25519 keypair generation, signing, verification, SHA-256, Base64, RNG

int ed25519_generate_keypair_pem(const char *priv_pem_path, char **pubkey_b64_out);
int ed25519_load_pubkey_b64_from_priv_pem(const char *priv_pem_path, char **pubkey_b64_out);
int ed25519_sign_b64(const char *priv_pem_path, const uint8_t *msg, size_t msg_len, char **sig_b64_out);
int ed25519_verify_b64(const char *pubkey_b64, const uint8_t *msg, size_t msg_len, const char *sig_b64);

int sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);
int random_bytes(uint8_t *buf, size_t len);
int base64_encode(const uint8_t *in, size_t in_len, char **out_b64);
int base64_decode(const char *in_b64, uint8_t **out, size_t *out_len);

#endif // CRYPTO_H
