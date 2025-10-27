#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "registry.h"
#include "ballots.h"
#include "tally.h"
#include "crypto.h"

static void print_usage(void) {
    printf("Usage:\n");
    printf("  securevoting admin register --name <Name>\n");
    printf("  securevoting voter vote --name <Name> --token <TokenHex> --choice <Choice>\n");
    printf("  securevoting admin tally\n");
}

static const char *arg_val(int argc, char **argv, const char *key) {
    for (int i = 1; i < argc - 1; ++i) {
        if (strcmp(argv[i], key) == 0) return argv[i+1];
    }
    return NULL;
}

static int cmd_admin_register(int argc, char **argv) {
    const char *name = arg_val(argc, argv, "--name");
    if (!name) { fprintf(stderr, "--name required\n"); return 1; }
    if (!registry_init()) { fprintf(stderr, "Failed to init registry\n"); return 1; }
    char *token_hex = NULL; char *pubb64 = NULL; char *pempath = NULL;
    if (!registry_register_voter(name, &token_hex, &pubb64, &pempath)) {
        fprintf(stderr, "Registration failed\n");
        return 1;
    }
    printf("Registered voter: %s\n", name);
    printf("Token: %s\n", token_hex);
    printf("PublicKey(b64): %s\n", pubb64);
    printf("PrivateKey(PEM path): %s\n", pempath);
    free(token_hex); free(pubb64); free(pempath);
    return 0;
}

static int cmd_voter_vote(int argc, char **argv) {
    const char *name = arg_val(argc, argv, "--name");
    const char *token = arg_val(argc, argv, "--token");
    const char *choice = arg_val(argc, argv, "--choice");
    if (!name || !token || !choice) { fprintf(stderr, "--name, --token, --choice required\n"); return 1; }

    if (!ballots_init()) { fprintf(stderr, "Failed to init ballots\n"); return 1; }

    // Load private key path and public key from registry
    char *pempath = NULL; char *pubb64 = NULL;
    if (!registry_lookup_priv_pem_by_name(name, &pempath)) {
        fprintf(stderr, "Voter not found in registry: %s\n", name);
        return 1;
    }
    if (!registry_lookup_pubkey_b64_by_name(name, &pubb64)) {
        fprintf(stderr, "Public key not found for: %s\n", name);
        free(pempath);
        return 1;
    }

    char msg[4096];
    snprintf(msg, sizeof(msg), "%s,%s", token, choice);

    char *sigb64 = NULL;
    if (!ed25519_sign_b64(pempath, (const unsigned char*)msg, strlen(msg), &sigb64)) {
        fprintf(stderr, "Signing failed\n");
        free(pempath); free(pubb64);
        return 1;
    }

    if (!ballots_append(token, choice, pubb64, sigb64)) {
        fprintf(stderr, "Failed to append ballot\n");
        free(pempath); free(pubb64); free(sigb64);
        return 1;
    }

    printf("Vote recorded for %s.\n", name);
    free(pempath); free(pubb64); free(sigb64);
    return 0;
}

static int cmd_admin_tally(void) {
    if (!tally_run()) return 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { print_usage(); return 1; }

    if (strcmp(argv[1], "admin") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        if (strcmp(argv[2], "register") == 0) {
            return cmd_admin_register(argc, argv);
        } else if (strcmp(argv[2], "tally") == 0) {
            return cmd_admin_tally();
        } else {
            print_usage();
            return 1;
        }
    } else if (strcmp(argv[1], "voter") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        if (strcmp(argv[2], "vote") == 0) {
            return cmd_voter_vote(argc, argv);
        } else {
            print_usage(); return 1;
        }
    }

    print_usage();
    return 1;
}
