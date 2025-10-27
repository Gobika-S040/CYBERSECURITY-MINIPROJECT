#ifndef BALLOTS_H
#define BALLOTS_H

int ballots_init(void);
int ballots_append(const char *token_hex, const char *choice, const char *pubkey_b64, const char *sig_b64);
const char *ballots_csv_path(void);

#endif // BALLOTS_H
