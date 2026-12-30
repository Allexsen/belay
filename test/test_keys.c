/*
 *  What a key looks like (test/expect/watch-keys.md KF-3 to KF-5): names,
 *  dummies, shapes. No key is written here: each is put together when the
 *  test runs, so that nobody's scanner takes this file for a leak.
 */
#include "belay_test.h"
#include "watch/keys.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

TEST(a_name_says_whether_its_value_is_a_key) {
    static const char *const YES[] = {
        "STRIPE_SECRET_KEY", "OPENAI_API_KEY", "apiKey", "api-key", "APIKEY", "GITHUB_TOKEN", "accessToken", "aws_secret_access_key", "aws_access_key_id", "DB_PASSWORD", "MYSQL_PWD",
        "smtp.pass", "JWT_SECRET", "PASSWORD_SALT", "clientSecret2", "NPM_AUTH", "client-key-data", "SENTRY_AUTH_TOKEN", "KEY", "USER_TOKEN", "FILE_ENCRYPTION_KEY", "CREDENTIALS", "PRIVATE_KEY", "S3Key", "X_KEYS_", "FILE_2_KEY_2",
    };
    static const char *const NO[] = {
        "AWS_REGION", "OPENAI_MODEL", "DATABASE_URL", "BUCKET", "", "_", "MONKEY", "KEYCLOAK_REALM", "TOKENIZER", "COMPASS", "AUTHOR", "NEXT_PUBLIC_API_KEY", "VITE_API_KEY",
        "REACT_APP_TOKEN", "EXPO_PUBLIC_KEY", "STRIPE_PUBLISHABLE_KEY", "SUPABASE_ANON_KEY", "SSH_KEY_PATH", "KEY_FILE", "SECRET_NAME", "TOKEN_TYPE", "AUTH_USER", "AUTH_HOST", "S3_KEY_PREFIX",
        "JWT_KEY_ALG", "tokenDir", "AUTH_PORT", "KEY_ALGORITHM", "PASSWORD_FILE_2", "KEY_PATH_3", "SECRET_NAME_29", "2_",
    };
    for (size_t i = 0; i < sizeof YES / sizeof YES[0]; i++) if (!key_named(YES[i], strlen(YES[i]))) BELAY_FAIL("%s says a key", YES[i]);
    for (size_t i = 0; i < sizeof NO / sizeof NO[0]; i++) if (key_named(NO[i], strlen(NO[i]))) BELAY_FAIL("%s says none", NO[i]);
}

TEST(a_dummy_is_no_key) {
    static const char *const YES[] = { "xxxxxxxxxxxxxxxxxxxx", "abababababab1212", "a1b2c3a1b2c3a1b2c3", "Zq7-example-9fK2mW", "Zq7EXAMPLE9fK2mW", "Zq79fK2mW-12345678", "abcdefghZq79fK2mW", "1234567", "" };
    static const char *const NO[] = { "Zq79fK2mWb", "Zq7-exampl-9fK2mW", "1234567-Zq79fK", "abcdefg-Zq79fK", "87654321Zq79f", "aZbYcXdW" };
    for (size_t i = 0; i < sizeof YES / sizeof YES[0]; i++) if (!key_dummy(YES[i], strlen(YES[i]))) BELAY_FAIL("%s is one", YES[i]);
    for (size_t i = 0; i < sizeof NO / sizeof NO[0]; i++) if (key_dummy(NO[i], strlen(NO[i]))) BELAY_FAIL("%s is none", NO[i]);
}

/* `~w80`: 80 of letters, digits, `_`, `-`; a: letters, digits; l: letters; s: small ones; d: digits; b: A to Z, 2 to 7; x: hex; X: hex, capitals too. */
static size_t made(const char *form, int more, char *out) {
    static const struct { char of; const char *set; } SETS[] = {
        { 'w', "Q-7bM_xK2pLz9VnRt4GcWf8HsYd3JqAe6" }, { 'a', "Q7bMxK2pLz9VnRt4GcWf8HsYd3JqAe6" }, { 'l', "QbMxKpLzVnRtGcWfHsYdJqAe" }, { 's', "qbmxkplz" }, { 'd', "7392640185" },
        { 'b', "Q7BMXK2PLZ3VNRT4GCWF5HSYD6JAE" }, { 'x', "7b2e9c4f8d3a6015" }, { 'X', "7B2e9C4f8D3a6015" },
    };
    size_t n = 0;
    for (const char *p = form; *p != '\0';) {
        if (*p != '~') { out[n++] = *p++; continue; }
        const char of = p[1];
        char *end;
        long k = strtol(p + 2, &end, 10);
        p = end;
        if (*p == '\0') k += more;                              /* the last part, shorter or longer */
        for (size_t s = 0; s < sizeof SETS / sizeof SETS[0]; s++)
            for (long i = 0; SETS[s].of == of && i < k; i++) out[n++] = SETS[s].set[(size_t)i % strlen(SETS[s].set)];
    }
    out[n] = '\0';
    return n;
}

static const struct { const char *name, *form; bool exact, over; } T[] = {        /* `exact`: one more is another thing; `over`: longer than the least */
    { "Anthropic key", "sk-ant-~s3~d2-~w80", false, false }, { "Anthropic key", "sk-ant-~s5~d2-~w95", false, true },
    { "OpenAI key", "sk-proj-~w40", false, false }, { "OpenAI key", "sk-svcacct-~w40", false, false }, { "OpenAI key", "sk-admin-~w40", false, false }, { "OpenAI key", "sk-~a20T3BlbkFJ~a20", true, false },
    { "GitHub token", "ghp_~a36", false, false }, { "GitHub token", "gho_~a36", false, false }, { "GitHub token", "ghu_~a36", false, false }, { "GitHub token", "ghs_~a36", false, false }, { "GitHub token", "ghr_~a36", false, false },
    { "GitHub token", "github_pat_~a22_~a59", true, false }, { "GitLab token", "glpat-~w20", false, false }, { "AWS key", "AKIA~b16", true, false }, { "AWS key", "ASIA~b16", true, false },
    { "private key", "-----BEGIN PRIVATE " "KEY-----\\n~a40", false, false }, { "private key", "-----BEGIN RSA PRIVATE " "KEY-----\\n~a40", false, false }, { "private key", "-----BEGIN EC PRIVATE " "KEY-----\\n~a40", false, false },
    { "private key", "-----BEGIN OPENSSH PRIVATE " "KEY-----\\n~a40", false, false }, { "private key", "-----BEGIN PRIVATE " "KEY-----\\n~a20\\n~a30==\\n~a0", false, true },
    { "Stripe live key", "sk_live_~a20", false, false }, { "Stripe live key", "rk_live_~a20", false, false },
    { "Slack token", "xoxb-~d10-~a20", false, false }, { "Slack token", "xoxa-~d13-~a20", false, false }, { "Slack token", "xoxe-~d11-~a20", false, false }, { "Slack token", "xoxp-~d12-~d12-~a20", false, true },
    { "Slack token", "xoxr-~d10-~a20", false, false }, { "Slack token", "xoxs-~d10-~a20", false, false },
    { "Slack webhook", "hooks.slack.com/services/T~b9/B~b9/~a20", false, false }, { "Discord webhook", "discord.com/api/webhooks/~d17/~w60", false, false }, { "Discord webhook", "discordapp.com/api/webhooks/~d20/~w60", false, false },
    { "npm token", "npm_~a36", true, false }, { "PyPI token", "pypi-AgEIcHlwaS5vcmc~w50", false, false }, { "Hugging Face token", "hf_~l34", true, false }, { "SendGrid key", "SG.~w22.~w43", true, false },
    { "Docker token", "dckr_pat_~w27", false, false }, { "Docker token", "dckr_oat_~w27", false, false }, { "DigitalOcean token", "dop_v1_~x64", true, false }, { "DigitalOcean token", "doo_v1_~x64", true, false },
    { "DigitalOcean token", "dor_v1_~x64", true, false }, { "Shopify token", "shpat_~X32", true, false }, { "Shopify token", "shpca_~x32", true, false }, { "Shopify token", "shppa_~X32", true, false }, { "Shopify token", "shpss_~x32", true, false },
};

/* What is found in `text`: `NAME at N, M long`, or `` */
static const char *found(const char *text, size_t n) {
    static char out[400];
    struct key_shape s[4];
    char *exact = malloc(n + 1);                                /* its end is the memory's: an overread shows */
    out[0] = '\0';
    if (exact == NULL) return "no memory";
    memcpy(exact, text, n);
    exact = realloc(exact, n > 0 ? n : 1);
    const size_t k = key_shapes(exact, n, s, 4);
    for (size_t i = 0, w = 0; i < k; i++) w += (size_t)snprintf(out + w, sizeof out - w, "%s%s at %zu, %zu long", i ? "; " : "", s[i].name, s[i].at, s[i].n);
    free(exact);
    return out;
}

TEST(each_shape_is_known_and_what_is_nearly_one_is_not) {
    char key[300], text[900], want[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        const size_t n = made(T[i].form, 0, key);
        snprintf(want, sizeof want, "%s at 0, %zu long", T[i].name, n);
        ASSERT_EQ_STR(want, found(key, n));
        snprintf(want, sizeof want, "%s at 3, %zu long", T[i].name, n);
        static const char *const AROUND[][2] = { { "= '", "'" }, { "a=\"", "\"," }, { "to ", "\n" }, { "://", "@github.com" }, { "k: ", ".x" }, { "x-/", ")" } };
        for (size_t j = 0; j < sizeof AROUND / sizeof AROUND[0]; j++) {
            if (AROUND[j][1][0] == '.' && strchr(T[i].form, '.') != NULL) continue;
            snprintf(text, sizeof text, "%s%s%s", AROUND[j][0], key, AROUND[j][1]);
            ASSERT_EQ_STR(want, found(text, strlen(text)));
        }
        /* part of a longer word */
        static const char *const BEFORE[] = { "x", "7", "_", "K" };
        for (size_t j = 0; j < sizeof BEFORE / sizeof BEFORE[0]; j++) {
            snprintf(text, sizeof text, "%s%s", BEFORE[j], key);
            if (found(text, strlen(text))[0] != '\0') BELAY_FAIL("%s after a %s", T[i].form, BEFORE[j]);
        }
        /* one short, and one more */
        const size_t less = made(T[i].form, -1, text);
        if (!T[i].over && found(text, less)[0] != '\0') BELAY_FAIL("%s, one short", T[i].form);
        const size_t more = made(T[i].form, 1, text);
        snprintf(want, sizeof want, "%s at 0, %zu long", T[i].name, more);
        ASSERT_EQ_STR(T[i].exact ? "" : want, found(text, more));
        /* cut anywhere it is none */
        for (size_t j = 0; !T[i].over && j < less; j++) if (found(key, j)[0] != '\0') BELAY_FAIL("%s, its first %zu", T[i].form, j);
        /* a dummy of the shape */
        for (size_t j = 0, body = 0; j < n; j++) {
            body |= T[i].form[j < strlen(T[i].form) ? j : 0] == '~' ? 1u : 0u;
            text[j] = body && strchr("-_./", key[j]) == NULL && j >= strcspn(T[i].form, "~") ? (key[j] >= '0' && key[j] <= '9' ? '5' : key[j] >= 'a' ? 'a' : 'A') : key[j];
        }
        if (strstr(T[i].form, "T3") == NULL && strstr(T[i].form, "slack") == NULL && found(text, n)[0] != '\0') BELAY_FAIL("%s, of few characters: %s", T[i].form, found(text, n));
    }
    /* two on a line, and one right after what is none */
    const size_t a = made("ghp_~a36", 0, key);
    snprintf(text, sizeof text, "%s,%s ghp_short %s", key, "npm_", key);
    snprintf(want, sizeof want, "GitHub token at 0, %zu long; GitHub token at %zu, %zu long", a, a + 16, a);
    ASSERT_EQ_STR(want, found(text, strlen(text)));
    /* after a line's end written out, and after a letter that only looks like one */
    static const struct { const char *before; bool is; } AFTER[] = { { "\\n", true }, { "\\r", true }, { "\\t", true }, { "n", false }, { "xn", false }, { "\\x", false }, { "\\", true } };
    for (size_t i = 0; i < sizeof AFTER / sizeof AFTER[0]; i++) {
        const size_t b = strlen(AFTER[i].before);
        snprintf(text, sizeof text, "%s%s", AFTER[i].before, key);
        snprintf(want, sizeof want, "GitHub token at %zu, %zu long", b, a);
        ASSERT_EQ_STR(AFTER[i].is ? want : "", found(text, strlen(text)));
    }
    ASSERT_EQ_STR("", found("", 0));
    ASSERT_EQ_STR("", found("\0ghp_\0", 6));
}

/* Keys that are public by design, or no key alone (KF-4's last words). */
TEST(what_is_no_shape_of_the_table) {
    static const char *const FORM[] = { "AIza~w35", "eyJ~a30.eyJ~a60.~w43", "sk_test_~a24", "pk_live_~a24", "-----BEGIN PRIVATE KEY-----\n~a64", "ghx_~a36", "sk-~a48", "sk-ant-~s3-~w80", "xoxz-~d10-~a24", "-----BEGIN DSA PRIVATE KEY-----\\n~a64", "-----BEGIN PUBLIC KEY-----\\n~a64",
                                        "AKIA~d16", "hf_~a34", "dop_v2_~x64", "discord.com/api/webhooks/~d16/~w60", "hooks.slack.com/services/~b9/B~b9/~a24" };
    char key[300];
    for (size_t i = 0; i < sizeof FORM / sizeof FORM[0]; i++) {
        const size_t n = made(FORM[i], 0, key);
        if (found(key, n)[0] != '\0') BELAY_FAIL("%s: %s", FORM[i], found(key, n));
    }
}

int main(void) {
    RUN(a_name_says_whether_its_value_is_a_key);
    RUN(a_dummy_is_no_key);
    RUN(each_shape_is_known_and_what_is_nearly_one_is_not);
    RUN(what_is_no_shape_of_the_table);
    return belay_test_report();
}
