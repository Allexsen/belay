/*
 *  The values of credentials files (test/expect/watch-access.md AC-8a) and
 *  the look for them (AC-8): which are taken, and in which forms found.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "belay_test.h"
#include "watch/secrets.h"

/* The names taken from a file's text, separated by a space. */
static const char *names(const char *text) {
    static char out[2000];
    struct secrets s = { 0 };
    out[0] = '\0';
    if (secrets_text(&s, "f", text, strlen(text)) == -1) return "memory";
    for (size_t i = 0; i < s.n; i++) {
        strcat(out, i ? " " : "");
        strcat(out, s.v[i].name);
    }
    secrets_free(&s);
    return out;
}

/* Whether the value of `line`, NAME=value, is found in `hay`. */
static bool found(const char *line, const char *hay, size_t n) {
    struct secrets s = { 0 };
    bool f[SECRETS_MAX] = { false };
    if (secrets_text(&s, ".env", line, strlen(line)) == 0 && secrets_ready(&s) == 0) secrets_look(&s, hay, n, f);
    secrets_free(&s);
    return f[0];
}
#define FOUND(hay) found("K=fk_9Qz7LmT4xW2+/a\n", hay, sizeof hay - 1)

TEST(a_value_that_looks_like_a_secret_is_taken_and_a_host_a_path_or_a_word_is_not) {
    ASSERT_EQ_STR("A B C D E F", names("A=fk_9Qz7LmT4xW2\nexport B=\"fk_9Qz7LmT4xW2\"\nC='fk 9Qz7' # no\nC=fk_9Qz7LmT4xW2 # a comment\n"
                                       "  D: fk_9Qz7LmT4xW2\nE = fk_9Qz7LmT4xW2\r\nF=AbCdEfGhIjKlMnOpQrStUv\n"));
    ASSERT_EQ_STR("", names("# A=fk_9Qz7LmT4xW2\nPORT=3000\nNODE_ENV=development\nSHORT=a1b2c3d4e5\nHOST=db1.internal.example.com\n"
                            "ADDR=db1.example.com:5432\nIP=10.20.30.40:8080\nL=localhost:54321\nURL=https://api1.example.com/v1/things\nP=/var/lib/app1/data\n"
                            "R=./certs/server1/key\nM=ops1@example.com\nW=abcdefghijklmnopqrstuvwxyz\nD=123456789012345\nS=two words 12345\n[section1234567]\n"));
    /* a URL's password is one, the rest of it is not */
    ASSERT_EQ_STR("DB", names("DB=postgres://app:s3cretPassw0rd@db.example.com:5432/x\nDB2=postgres://app@db.example.com/x1234567890\nDB3=postgres://u:short@h/x\n"));
    /* .aws/credentials, .git-credentials, .netrc, .kube/config */
    ASSERT_EQ_STR("aws_access_key_id aws_secret_access_key", names("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"));
    ASSERT_EQ_STR("password", names("https://me:ghp_abcdef0123456789@github.com\n"));
    ASSERT_EQ_STR("password", names("machine api.example.com login me password hunter2hunter2\n"));
    ASSERT_EQ_STR("token", names("users:\n- name: me\n  user:\n    token: eyJhbGciOi1234567890\n"));
}

/* A project's file is whoever wrote it's: a value too long to be a secret is none (review of #217: it overran what is read at once) */
TEST(an_address_is_none_and_a_password_with_its_signs_is) {
    ASSERT_EQ_STR("", names("A_KEY=some.body1@mail.example.com\nB_KEY=x1@example.co\nC_KEY=first1.last@sub.dom.museum\nD_KEY=a1@b.abcdefghijklmnopqrstuvwx\n"));
    ASSERT_EQ_STR("A B C D E F G", names("A=Zq7ab.Kd9@mLp2xQ4\nB=Zq7ab@Kd9.mLp2xQ4\nC=a1@b@example.com\nD=Zq7ab.Kd9@mLpxQ\nE=Zq7abKd9mL@.pxQa\nF=a1@b.abcdefghijklmnopqrstuvwxy\nG=Zq7ab1@example.c\n"));
}

TEST(a_value_too_long_is_not_taken) {
    static char big[700000];
    memset(big, 'a', sizeof big - 1);
    memcpy(big, "K=1", 3);
    ASSERT_EQ_STR("", names(big));
    big[2 + 8192] = '\0';
    ASSERT_EQ_STR("K", names(big));
    struct secrets s = { 0 };
    ASSERT_EQ_INT(0, secrets_text(&s, "f", big, strlen(big)));
    ASSERT_TRUE(secrets_longest(&s) <= 4 * 8192);
    secrets_free(&s);
}

TEST(a_private_key_is_known_by_a_line_from_the_middle_of_its_body) {
    char key[1200] = "-----BEGIN OPENSSH PRIVATE KEY-----\n", line[80];
    for (int i = 0; i < 8; i++) {
        snprintf(line, sizeof line, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAA%c%dxyQ==\n", 'A' + i, i);
        strcat(key, line);
    }
    strcat(key, "-----END OPENSSH PRIVATE KEY-----\n");
    ASSERT_EQ_STR("a private key", names(key));
    struct secrets s = { 0 };
    bool f[SECRETS_MAX] = { false };
    ASSERT_EQ_INT(0, secrets_text(&s, "k", key, strlen(key)));
    ASSERT_EQ_INT(0, secrets_ready(&s));
    secrets_look(&s, key, 120, f);              /* its start, alike in every such key */
    ASSERT_TRUE(!f[0]);
    secrets_look(&s, key, strlen(key), f);
    ASSERT_TRUE(f[0]);
    secrets_free(&s);
    /* on one line of a file that has others, by its name; and the same line of the body as where it has lines of its own */
    ASSERT_EQ_STR("A_KEY FIREBASE_PRIVATE_KEY B_KEY", names("A_KEY=mk9Qz7LmT4xW2vB8nR\nFIREBASE_PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEF\\nAASCBKcwggSjAgEAAoIBAQC7Zx9Q\\nm3LkMIIEvQIBADANBgkqhkiG9w0B\\n-----END PRIVATE KEY-----\\n\"\nB_KEY=omk9Qz7LmT4xW2vB8nR\n"));
    ASSERT_EQ_STR("A_KEY a private key B_KEY", names("A_KEY=mk9Qz7LmT4xW2vB8nR\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\nB_KEY=omk9Qz7LmT4xW2vB8nR\n"));
    ASSERT_EQ_STR("K1 K2", names("export K1='-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----'\nK2: \"-----BEGIN EC PRIVATE KEY-----\\nAASCBKcwggSjAgEAAoIBAQC7Zx9Q\\n-----END EC PRIVATE KEY-----\"\n"));
    ASSERT_EQ_STR("a private key", names("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nA_KEY=mk9Qz7LmT4xW2vB8nR\n"));       /* no end: all that follows is of it */
    ASSERT_EQ_STR("", names("K='-----BEGIN PRIVATE KEY-----\\nshort\\n-----END PRIVATE KEY-----'\n"));
    s = (struct secrets){ 0 };
    f[0] = f[1] = false;
    static const char ONE[] = "K=\"-----BEGIN PRIVATE KEY-----\\r\\nMIIEvQIBADANBgkqhkiG9w0BAQEF\\r\\nAASCBKcwggSjAgEAAoIBAQC7Zx9Q\\r\\nm3LkMIIEvQIBADANBgkqhkiG9w0B\\r\\n-----END PRIVATE KEY-----\"";
    ASSERT_EQ_INT(0, secrets_text(&s, "k", ONE, strlen(ONE)));
    ASSERT_EQ_INT(0, secrets_ready(&s));
    ASSERT_EQ_STR("AASCBKcwggSjAgEAAoIBAQC7Zx9Q", s.n == 1 && s.nd[s.v[0].plain].n == 28 ? "AASCBKcwggSjAgEAAoIBAQC7Zx9Q" : "another");
    secrets_look(&s, "\nAASCBKcwggSjAgEAAoIBAQC7Zx9Q\n", 30, f);
    ASSERT_TRUE(f[0]);
    secrets_free(&s);
    /* its line whole, however long, and none that is short */
    static const size_t LONG[] = { 23, 24, 70, 76, 1600, 8192, 8193 };
    for (size_t i = 0; i < sizeof LONG / sizeof LONG[0]; i++) {
        static char one[8300];
        snprintf(one, sizeof one, "%s", "-----BEGIN PRIVATE KEY-----\n");
        size_t at = strlen(one);
        for (size_t k = 0; k < LONG[i]; k++) one[at++] = "MIIEvQIBADANBgkqhkiG9w0BAQEF"[k % 28];
        snprintf(one + at, sizeof one - at, "\n-----END PRIVATE KEY-----\n");
        s = (struct secrets){ 0 };
        ASSERT_EQ_INT(0, secrets_text(&s, "k", one, strlen(one)));
        ASSERT_EQ_INT(LONG[i] >= 24 && LONG[i] <= 8192, (int)s.n);
        if (s.n == 1) ASSERT_EQ_INT((int)LONG[i], (int)s.nd[s.v[0].plain].n);
        secrets_free(&s);
    }
    s = (struct secrets){ 0 };
    static const char CRLF[] = "-----BEGIN PRIVATE KEY-----\r\nMIIEvQIBADANBgkqhkiG9w0BAQEF\r\nAASCBKcwggSjAgEAAoIBAQC7Zx9Q\r\nm3LkMIIEvQIBADANBgkqhkiG9w0B\r\n-----END PRIVATE KEY-----\r\n";
    ASSERT_EQ_INT(0, secrets_text(&s, "k", CRLF, strlen(CRLF)));
    ASSERT_TRUE(s.n == 1 && s.nd[s.v[0].plain].n == 28 && memcmp(s.nd[s.v[0].plain].p, "AASCBKcwggSjAgEAAoIBAQC7Zx9Q", 28) == 0);
    secrets_free(&s);
    ASSERT_EQ_STR("", names("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUabc123\n-----END CERTIFICATE-----\n"));
}

/* fk_9Qz7LmT4xW2+/a, worked out with Python's base64, hex and quote */
TEST(a_value_is_found_as_it_is_and_encoded_wherever_it_starts) {
    ASSERT_TRUE(FOUND("curl -H Bearer fk_9Qz7LmT4xW2+/a"));
    ASSERT_TRUE(FOUND("K=fk_9Qz7LmT4xW2+/a\n"));
    ASSERT_TRUE(FOUND("ZmtfOVF6N0xtVDR4VzIrL2E="));             /* base64 of it */
    ASSERT_TRUE(FOUND("Sz1ma185UXo3TG1UNHhXMisvYQo="));         /* of K=...\n: two bytes before it */
    ASSERT_TRUE(FOUND("eGZrXzlRejdMbVQ0eFcyKy9h"));             /* of x...: one before it */
    ASSERT_TRUE(FOUND("666b5f39517a374c6d54347857322b2f61"));
    ASSERT_TRUE(FOUND("666B5F39517A374C6D54347857322B2F61"));
    ASSERT_TRUE(FOUND("k=fk_9Qz7LmT4xW2%2B%2Fa&x=1"));
    ASSERT_TRUE(!FOUND("fk_9Qz7LmT4xW2+/b"));
    ASSERT_TRUE(!FOUND("fk_9Qz7LmT4xW2+/"));                    /* cut short */
    ASSERT_TRUE(!FOUND(""));
    ASSERT_TRUE(!found("K=short\n", "short", 5));
}

int main(void) {
    RUN(a_value_that_looks_like_a_secret_is_taken_and_a_host_a_path_or_a_word_is_not);
    RUN(an_address_is_none_and_a_password_with_its_signs_is);
    RUN(a_value_too_long_is_not_taken);
    RUN(a_private_key_is_known_by_a_line_from_the_middle_of_its_body);
    RUN(a_value_is_found_as_it_is_and_encoded_wherever_it_starts);
    return belay_test_report();
}
