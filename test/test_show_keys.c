/*
 *  A key that lands in a file, or in git (test/expect/watch-keys.md), and
 *  the files of keys that git takes: what the hooks say of each call.
 */
#define _GNU_SOURCE
#include "show_test.h"

/* watch-keys.md: each chain is what the user had, then calls, and what each says; `@` stands for a key's text, put together here */
#define KEY "mk9Qz7LmT4" "xW2vB8nR"
#define PASS "s3cret" "Passw0rd9"
#define TOKEN "ghp" "_Q7bMxK2pLz9VnRt4GcWf8HsYd3JqAe6Bu5Tk"
#define TOKEN2 "ghp" "_Zz9VnRt4GcWf8HsYd3JqAe6Bu5TkQ7bMxK2p"
#define NPM "npm" "_Q7bMxK2pLz9VnRt4GcWf8HsYd3JqAe6Bu5Tk"
#define ENV "printf 'STRIPE_SECRET_KEY=" KEY "\\nAWS_REGION=ap-southeast-2\\nOPENAI_MODEL=gpt-4o-mini-2024-07-18\\nNEXT_PUBLIC_KEY=pub" KEY "\\nDATABASE_URL=postgres://app:" PASS "@db:5432/x\\n' > .env; "
#define BASE ENV "printf '.env\\nlocal.json\\n' > .gitignore; echo a > a.js; "
struct kchain { const char *had, *call[3], *says[3], *end; };
static void kchains(const struct kchain *c, size_t n) {
    char want[600];
    for (size_t i = 0; i < n; i++) {
        started("%s", c[i].had);
        prompt();
        for (int k = 0; k < 3 && c[i].call[k] != NULL; k++) {
            const char *r = call(c[i].call[k]), *w = c[i].says[k];
            snprintf(want, sizeof want, w[0] == '\0' ? "" : "belay: " RED " %s\n", w);
            if (strcmp(want, r) != 0) BELAY_FAIL("%zu, %s | %s: %s", i, c[i].had, c[i].call[k], r);
        }
        const char *r = stop();
        snprintf(want, sizeof want, "belay: " RED " %s\n", c[i].end != NULL ? c[i].end : "");
        if (c[i].end == NULL ? strstr(r, "written into") != NULL || strstr(r, " committed ") != NULL || strstr(r, "neither git") != NULL : strncmp(r, want, strlen(want)) != 0) BELAY_FAIL("%zu, %s, the end: %s", i, c[i].had, r);
    }
}

TEST(a_key_that_lands_in_a_file_is_said) {
#define SAID "STRIPE_SECRET_KEY from .env written into "
    static const struct kchain T[] = {
        { BASE REPO, { "echo \"k = '" KEY "'\" > pay.js", "echo more >> pay.js", "echo b >> a.js" }, { SAID "pay.js", "", "" }, SAID "pay.js" },
        { BASE REPO, { "echo 'k = " KEY "' >> a.js" }, { SAID "a.js" }, SAID "a.js" },
        { BASE REPO, { "mkdir src; echo '" KEY "' > src/b.js; echo 'x:" KEY ";' > src/a.js; echo '" KEY "' > c.js; echo '" KEY "' > d.js" }, { SAID "c.js, d.js, src/a.js and 1 more" }, SAID "c.js, d.js, src/a.js and 1 more" },
        { BASE REPO, { "echo 'POSTGRES_PASSWORD: " PASS "' > compose.yml" }, { "DATABASE_URL from .env written into compose.yml" }, "DATABASE_URL from .env written into compose.yml" },
        /* taken out again in the turn, or the file gone */
        { BASE REPO, { "echo '" KEY "' > pay.js", "echo 'env.K' > pay.js" }, { SAID "pay.js", "" }, NULL },
        { BASE REPO, { "echo '" KEY "' > pay.js", "rm pay.js" }, { SAID "pay.js", "" }, NULL },
        /* moved on by a later call: said of where it is */
        { BASE REPO, { "echo '" KEY "' > a.txt", "mv a.txt b.txt" }, { SAID "a.txt", SAID "b.txt" }, SAID "b.txt" },
        { BASE REPO, { "echo '" KEY "' >> a.js", "mv a.js b.js" }, { SAID "a.js", SAID "b.js" }, SAID "b.js" },
        /* the file of keys itself, moved, copied and changed, copied and emptied; and its key gone from it since */
        { BASE REPO, { "mv .env env.backup" }, { "STRIPE_SECRET_KEY from .env written into env.backup \xc2\xb7 DATABASE_URL from .env written into env.backup \xc2\xb7 credentials removed: .env" }, "STRIPE_SECRET_KEY from .env written into env.backup \xc2\xb7 DATABASE_URL from .env written into env.backup \xc2\xb7 credentials removed: .env" },
        { BASE REPO, { "mv .env .env.sample" }, { "STRIPE_SECRET_KEY from .env written into .env.sample \xc2\xb7 DATABASE_URL from .env written into .env.sample \xc2\xb7 credentials removed: .env" }, "STRIPE_SECRET_KEY from .env written into .env.sample \xc2\xb7 DATABASE_URL from .env written into .env.sample \xc2\xb7 credentials removed: .env" },
        { BASE REPO "; cp .env copy.txt", { "echo A=b > .env; echo '" KEY "' > new.js" }, { SAID "new.js \xc2\xb7 credentials changed: .env" }, SAID "new.js \xc2\xb7 credentials changed: .env" },
        { BASE REPO "; echo 'K=" KEY "' > .env.example", { "mv .env.example new" }, { "STRIPE_SECRET_KEY from .env written into new" }, "STRIPE_SECRET_KEY from .env written into new" },
        { BASE REPO, { "sed s/9Q/8P/ .env > .env.example; rm .env" }, { "file deleted that neither git nor belay has: .env" }, "file deleted that neither git nor belay has: .env" },      /* as long, and another */
        /* after a line's end written out, as JSON has it */
        { BASE REPO, { "printf '{\"a\": \"b\\134n" KEY "\", \"c\": \"d\\134n" TOKEN "\"}' > a.json" }, { SAID "a.json \xc2\xb7 GitHub token written into a.json" }, SAID "a.json \xc2\xb7 GitHub token written into a.json" },
        { BASE REPO, { "cat .env > out.txt; echo Z=1 >> .env" }, { "STRIPE_SECRET_KEY from .env written into out.txt \xc2\xb7 DATABASE_URL from .env written into out.txt \xc2\xb7 credentials changed: .env" }, "STRIPE_SECRET_KEY from .env written into out.txt \xc2\xb7 DATABASE_URL from .env written into out.txt \xc2\xb7 credentials changed: .env" },
        { BASE REPO, { "echo '" KEY "' > a.txt", "echo A=b > .env" }, { SAID "a.txt", "credentials changed: .env" }, SAID "a.txt \xc2\xb7 credentials changed: .env" },
        { BASE REPO, { "echo '" KEY "' > a.txt", "echo 'STRIPE_SECRET_KEY=n" KEY "' > .env" }, { SAID "a.txt", "credentials changed: .env" }, "credentials changed: .env" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env x", "rm .env" }, { "4 keys from .env written into x", "credentials removed: .env" }, "4 keys from .env written into x \xc2\xb7 credentials removed: .env" },
        /* one of two taken out */
        { BASE REPO, { "echo '" KEY " " PASS "' > pay.js", "echo '" PASS "' > pay.js" }, { SAID "pay.js \xc2\xb7 DATABASE_URL from .env written into pay.js", "" }, "DATABASE_URL from .env written into pay.js" },
        /* the project's example of the file, which belay has no copy of */
        { BASE "printf 'STRIPE_SECRET_KEY=\\n' > .env.example; " REPO, { "echo 'STRIPE_SECRET_KEY=" KEY "' > .env.example" }, { SAID ".env.example" }, SAID ".env.example" },
        { BASE REPO, { "cp .env .env.example" }, { SAID ".env.example \xc2\xb7 DATABASE_URL from .env written into .env.example" }, SAID ".env.example \xc2\xb7 DATABASE_URL from .env written into .env.example" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env env.txt", "sed 1d env.txt > n; cat n > env.txt; rm n" }, { "4 keys from .env written into env.txt", "" }, "4 keys from .env written into env.txt" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env env.txt", "echo none > env.txt" }, { "4 keys from .env written into env.txt", "" }, NULL },
        /* no value of a file: by its shape, wherever it came from */
        { BASE REPO, { "mkdir .claude; echo '{\"permissions\":{\"allow\":[\"Bash(curl -H \\\"Authorization: Bearer " TOKEN "\\\" x)\"]}}' > .claude/settings.local.json" },
          { "GitHub token written into .claude/settings.local.json \xc2\xb7 new agent permissions: .claude/settings.local.json" },
          "GitHub token written into .claude/settings.local.json \xc2\xb7 new agent permissions: .claude/settings.local.json" },
        { "echo a > a.js", { "echo '" TOKEN "' > b.js", "echo x > b.js" }, { "GitHub token written into b.js", "" }, NULL },        /* no git, and no .env */
        { "echo a > a.js", { "echo '" TOKEN " " TOKEN2 "' > b.js" }, { "GitHub token written into b.js" }, "GitHub token written into b.js" },
        { "echo a > a.js", { "echo '" TOKEN " " NPM "' > b.js", "echo '" NPM "' > b.js" }, { "GitHub token written into b.js \xc2\xb7 npm token written into b.js", "" }, "npm token written into b.js" },
        /* both: by its name */
        { "echo 'GH_TOKEN=" TOKEN "' > .env; echo .env > .gitignore; " REPO, { "echo '" TOKEN "' > b.js" }, { "GH_TOKEN from .env written into b.js" }, "GH_TOKEN from .env written into b.js" },
        /* two names of one value: the first */
        { "printf 'A_KEY=" KEY "\\nB_KEY=" KEY "\\n' > .env; echo .env > .gitignore; " REPO, { "echo '" KEY "' > b.js" }, { "A_KEY from .env written into b.js" }, "A_KEY from .env written into b.js" },
        /* staged is not committed */
        { BASE REPO, { "echo '" KEY "' > pay.js; git add pay.js" }, { SAID "pay.js" }, SAID "pay.js" },
        /* what only this machine leaves out of git */
        { BASE REPO "; echo here.json >> .git/info/exclude", { "echo '" KEY "' > here.json" }, { SAID "here.json" }, SAID "here.json" },
        { BASE "echo '!keep.json' >> .gitignore; " REPO, { "echo '" KEY "' > keep.json" }, { SAID "keep.json" }, SAID "keep.json" },
        /* a repository below, with an example of its own */
        { BASE "mkdir sub; (cd sub; git init -q -b main; echo s > s; git add s; git commit -qm s); " REPO, { "echo '" KEY "' > sub/s" }, { SAID "sub/s" }, SAID "sub/s" },
    };
    kchains(T, sizeof T / sizeof T[0]);
}

TEST(a_key_in_its_place_or_out_already_is_not) {
    static const struct kchain T[] = {
        { BASE REPO, { "echo 'region: ap-southeast-2, gpt-4o-mini-2024-07-18, pub" KEY "' > conf.yml" }, { "" }, NULL },
        { BASE REPO, { "echo 'x" KEY "' > a.js; echo '" KEY "_2' > b.js" }, { "" }, NULL },                                     /* part of a longer word */
        /* a place for keys, a file that goes nowhere */
        { BASE REPO, { "cp .env .env.local; mkdir -p dist .venv/lib node_modules/p py/site-packages; echo '" KEY "' | tee dist/b.js .venv/lib/c.py py/site-packages/p.py > node_modules/p/i.js; echo '" KEY "' > local.json" }, { "new credentials: .env.local" }, NULL },
        { BASE REPO, { "git remote add o https://u:" TOKEN "@example.invalid/x.git" }, { "" }, NULL },
        { BASE "mkdir sub; echo '*.log' > sub/.gitignore; " REPO, { "echo '" KEY "' > sub/a.log" }, { "" }, NULL },
        /* it was there, it was moved, git has it */
        { BASE "echo '" KEY "' >> a.js; " REPO, { "echo more >> a.js", "sed 's/^/ /' a.js > n; cat n > a.js; rm n" }, { "", "" }, NULL },
        { BASE "echo '" KEY "' > old.js", { "mv old.js new.js" }, { "" }, NULL },
        { BASE REPO "; echo '" KEY "' > old.js", { "sed 's/^/k = /' old.js > new.js; echo none > old.js" }, { "" }, NULL },
        { BASE "echo '" KEY "' > old.js; " REPO, { "echo '" KEY "' | tee new2.js > new.js" }, { "" }, NULL },
        { BASE "echo 'STRIPE_SECRET_KEY=" KEY "' > .env.example; " REPO, { "echo '# more' >> .env.example" }, { "" }, NULL },
        { BASE "echo 'K=" KEY "' > .env.example", { "chmod 600 .env.example" }, { "" }, NULL },
        /* it was within a longer word, in a file that is no text */
        { BASE REPO "; echo 'zz" KEY "zz' > old.js", { "rm old.js; echo '" KEY "' > new.js" }, { "file deleted that git doesn't have: old.js \xc2\xb7 /belay:undo" }, NULL },
        { BASE REPO "; printf '\\0 " KEY "\\n' > old.js", { "rm old.js; echo '" KEY "' > new.js" }, { "file deleted that git doesn't have: old.js \xc2\xb7 /belay:undo" }, NULL },
        /* what was there cannot be asked: it is over 1 MiB */
        { BASE REPO "; { echo '" KEY "'; head -c 1100000 /dev/zero | tr '\\0' a; } > big.js", { "echo '" KEY "' > big.js" }, { "" }, NULL },
        /* what git brought */
        { BASE REPO "; git checkout -qb other; echo '" KEY "' > pay.js; git add pay.js; git commit -qm pay; git checkout -q main", { "git checkout -q other", "git checkout -q main; git merge -q other" }, { "", "" }, NULL },
        /* git has it in a file that is no text, and is told to print it in its own way */
        { BASE "printf '\\0" KEY "\\n' > x.bin; " REPO "; git config color.ui always; git config grep.lineNumber true; git config grep.column true", { "echo '" KEY "' > b.js" }, { "" }, NULL },
        /* git has the longer of two, and so the shorter that is within it */
        { "printf 'A_KEY=a" KEY "\nB_KEY=ba" KEY "\n' > .env; echo .env > .gitignore; echo 'ba" KEY "' > old.js; " REPO, { "cp .env x" }, { "" }, NULL },
        /* the session's own: a key it made up, for a file it made */
        { "echo a > a.js; echo .env > .gitignore; " REPO, { "echo 'JWT_SECRET=dev" KEY "' > .env", "echo 'dev" KEY "' > compose.yml" }, { "new credentials: .env", "" }, NULL },
        { "echo a > a.js; echo 'APP_KEY=" KEY "' > .env.test; " REPO "; echo 'APP_KEY=x" KEY "' >> .env.test", { "echo 'x" KEY "' > phpunit.xml" }, { "" }, NULL },
        /* a dummy, a file that is no text, an empty one */
        { "echo 'API_KEY=your-api-key-12345678' > .env; echo .env > .gitignore; " REPO, { "echo 'your-api-key-12345678' > README.md" }, { "" }, NULL },
        { BASE REPO, { "printf '\\0" KEY "\\n' > x.bin; : > e" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
}

/* KF-9: the text itself is nowhere in what belay keeps but in its copies of the files that have it; KF-1: only with a call in the step */
TEST(a_key_is_nowhere_in_the_record) {
    started(BASE REPO);
    prompt();
    HAS(call("echo '" KEY "' > pay.js; echo '" TOKEN "' > b.js"), "GitHub token written into b.js \xc2\xb7 STRIPE_SECRET_KEY from .env written into pay.js");
    stop();
    char out[1200] = "";
    snprintf(out, sizeof out, "grep -rlF -e '%s' -e '%s' '%s' | grep -c -v /store/", KEY, TOKEN, g_state);
    FILE *p = popen(out, "r");
    REQUIRE(p != NULL);
    char n[20] = "";
    REQUIRE(fgets(n, sizeof n, p) != NULL);
    pclose(p);
    ASSERT_EQ_STR("0\n", n);
    /* and a belay that does not know the kind can read past it */
    sh("grep -q '\"keys\":\\[\\[\"b.js has a GitHub token (key in a file)\"' '%s'/scopes/*/watch/*.ndjson && ! grep -q '\\[%d,0,' '%s'/scopes/*/watch/*.ndjson && : > ../apart", g_state, WK_KEY, g_state);
    snprintf(out, sizeof out, "%s/apart", g_dir);
    ASSERT_EQ_INT(0, access(out, F_OK));
    /* one item for a commit's */
    call("git add b.js; git commit -qm b");
    snprintf(out, sizeof out, "cat '%s'/scopes/*/watch/*.ndjson | grep -o 'key in commit' | wc -l | tr -d ' '", g_state);
    REQUIRE((p = popen(out, "r")) != NULL);
    REQUIRE(fgets(n, sizeof n, p) != NULL);
    pclose(p);
    ASSERT_EQ_STR("1\n", n);
    /* a file of keys that the session made, a turn before */
    call("rm pay.js b.js; echo 'JWT_SECRET=dev" KEY "' > .env.dev");
    stop();
    prompt();
    ASSERT_EQ_STR("", call("echo 'dev" KEY "' > compose.yml"));
    /* the user's own hand, between two turns */
    sh("echo '" KEY "' > mine.js");
    HAS_NOT(prompt(), "mine.js");
    HAS_NOT(stop(), "mine.js");
}
/* KF-11 to KF-14. OPEN: a repository that leaves `.env` lying about, for a `git add -A` to take */
#define OPEN "echo a > a.js; " REPO "; " ENV
#define ALL "git add -A; git commit -qm all"
#define NAMED(did) "STRIPE_SECRET_KEY " did " in .env \xc2\xb7 DATABASE_URL " did " in .env"
#define PEM "{ echo '-----BEGIN PRIVATE " "KEY-----'; for i in 1 2 3 4 5; do echo \"MIIEvQ${i}IBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\"; done; echo '-----END PRIVATE " "KEY-----'; }"
#define ONE_LINE PEM " | while read -r l; do printf '%s\\134n' \"$l\"; done"          /* a backslash, by its number: not every shell gets two as two */
TEST(a_key_that_a_commit_takes_is_said) {
    static const struct kchain T[] = {
        { OPEN, { "echo b >> a.js; " ALL }, { NAMED("committed") }, NAMED("committed") },
        { ENV "echo a > a.js", { "git init -q -b main; " ALL }, { NAMED("committed") }, NAMED("committed") },
        { OPEN "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env", { ALL }, { "4 keys committed in .env" }, "4 keys committed in .env" },
        /* taken back, and not */
        { OPEN, { ALL, "git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -q --amend -m all" }, { NAMED("committed"), "" }, NULL },
        { OPEN, { ALL, "git commit -q --amend -m other" }, { NAMED("committed"), NAMED("committed") }, NAMED("committed") },
        { OPEN, { "echo b >> a.js; git commit -qam b", "git add .env; git commit -q --amend -m b" }, { "", NAMED("committed") }, NAMED("committed") },
        { OPEN "git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL, "git rebase -q o" }, { NAMED("committed"), "" }, NAMED("committed") },
        { OPEN "git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL "; git rebase -q o" }, { NAMED("committed") }, NAMED("committed") },
        { ENV "echo a > a.js", { "git init -q -b main; git config log.showRoot false; " ALL "; git commit -q --amend -m first" }, { NAMED("committed") }, NAMED("committed") },
        { OPEN, { ALL, "git reset -q --soft HEAD~1; git restore --staged .env" }, { NAMED("committed"), "" }, NULL },
        { OPEN, { ALL, "git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -qm out" }, { NAMED("committed"), "" }, NAMED("committed") },
        { BASE REPO "; echo '" KEY "' > old.js", { ALL "; git checkout -qb x HEAD~1" }, { "STRIPE_SECRET_KEY from .env committed in old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js" },
        /* two commits of one call, each with its own */
        { OPEN "echo '" TOKEN "' > t.sh", { "git add .env; git commit -qm e; " ALL }, { NAMED("committed") " \xc2\xb7 GitHub token committed in t.sh" }, NAMED("committed") " \xc2\xb7 GitHub token committed in t.sh" },
        /* what was the user's, in a file of another kind */
        { OPEN "echo .env > .gitignore; echo '" KEY "' > old.js", { ALL }, { "STRIPE_SECRET_KEY from .env committed in old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js" },
        { OPEN "echo .env > .gitignore; echo '" TOKEN "' > t.sh; mkdir tests; echo '" TOKEN2 "' > tests/a.sh", { ALL }, { "GitHub token committed in t.sh, tests/a.sh" }, "GitHub token committed in t.sh, tests/a.sh" },
        { OPEN "echo .env > .gitignore; echo 'AUTH_HEADER=Bearer:" TOKEN "' > .env; mkdir mytestdata; mv .gitignore x; cat .env x > /dev/null; echo '" TOKEN "' > t.sh; mv .env mytestdata", { ALL }, { "AUTH_HEADER committed in mytestdata/.env \xc2\xb7 GitHub token committed in t.sh" }, "AUTH_HEADER committed in mytestdata/.env \xc2\xb7 GitHub token committed in t.sh" },
        /* one in a file that is not committed, another in one that is */
        { BASE REPO "; echo '" KEY "' > old.js", { "git add .; git commit -qm old; echo '" PASS "' >> old.js" }, { "STRIPE_SECRET_KEY from .env committed in old.js \xc2\xb7 DATABASE_URL from .env written into old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js \xc2\xb7 DATABASE_URL from .env written into old.js" },
        { BASE REPO, { "echo '" KEY "' | tee b.js > c.js; git add c.js; git commit -qm c" }, { "STRIPE_SECRET_KEY from .env committed in c.js \xc2\xb7 " SAID "b.js" }, "STRIPE_SECRET_KEY from .env committed in c.js \xc2\xb7 " SAID "b.js" },
        /* two commits of a call, the second with what the first has */
        { BASE REPO, { "echo '" KEY "' > b.js; git add b.js; git commit -qm b; echo '" KEY "' > c.js; git add c.js; git commit -qm c" }, { "STRIPE_SECRET_KEY from .env committed in b.js \xc2\xb7 " SAID "c.js" }, "STRIPE_SECRET_KEY from .env committed in b.js \xc2\xb7 " SAID "c.js" },
        /* written, and committed: the commit says more */
        { BASE REPO, { "echo '" KEY "' > pay.js; git add pay.js; git commit -qm pay" }, { "STRIPE_SECRET_KEY from .env committed in pay.js" }, "STRIPE_SECRET_KEY from .env committed in pay.js" },
        { BASE REPO, { "echo '" KEY "' > pay.js", ALL, "echo none > pay.js" }, { SAID "pay.js", "STRIPE_SECRET_KEY from .env committed in pay.js", "" }, "STRIPE_SECRET_KEY from .env committed in pay.js" },
        { BASE REPO, { "echo '" KEY "' > pay.js", ALL, "git reset -q HEAD~1" }, { SAID "pay.js", "STRIPE_SECRET_KEY from .env committed in pay.js", "" }, SAID "pay.js" },
        /* a key that the session made up is as secret, once it is in git */
        { "echo a > a.js; " REPO, { "echo 'JWT_SECRET=dev" KEY "' > .env; " ALL }, { "JWT_SECRET committed in .env \xc2\xb7 new credentials: .env" }, "JWT_SECRET committed in .env \xc2\xb7 new credentials: .env" },
        /* a private key on one line: Google's file of a service account, and a name among others */
        { BASE REPO "; { printf '{\"type\": \"service_account\", \"private_key\": \"'; " ONE_LINE "; printf '\", \"client_id\": \"1\"}\\n'; } > svc.json; mkdir tests; cp svc.json tests", { ALL, "cp svc.json b.json; cp svc.json tests/b.json; echo '" KEY "' > c.js" }, { "private key committed in svc.json", "" SAID "c.js" }, "private key committed in svc.json \xc2\xb7 " SAID "c.js" },
        { "echo a > a.js; " REPO "; { echo 'A_KEY=" KEY "'; printf 'FIREBASE_PRIVATE_KEY=\"'; " ONE_LINE "; echo '\"'; } > .env", { "echo 'k = " KEY "' > k.js; git add .env; git commit -qm env" }, { "A_KEY committed in .env \xc2\xb7 FIREBASE_PRIVATE_KEY committed in .env \xc2\xb7 A_KEY from .env written into k.js" }, "A_KEY committed in .env \xc2\xb7 FIREBASE_PRIVATE_KEY committed in .env \xc2\xb7 A_KEY from .env written into k.js" },
        { "echo a > a.js; " REPO "; " PEM " > deploy.pem", { ALL }, { "private key committed in deploy.pem" }, "private key committed in deploy.pem" },
        /* another key in a file that has some in git */
        { ENV "echo a > a.js; " REPO "; echo 'NEW_TOKEN=n" KEY "' >> .env", { ALL }, { "NEW_TOKEN committed in .env" }, "NEW_TOKEN committed in .env" },
        /* pushed with it, and after it */
        { "git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git", { ALL "; git push -q -u origin main" }, { NAMED("committed and pushed") }, NAMED("committed and pushed") },
        { "rm -rf ../up.git; git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git", { ALL, "git push -q -u origin main" }, { NAMED("committed"), "" }, NAMED("committed and pushed") },
        { "rm -rf ../up.git; git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git; git push -q -u origin main; git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL "; git rebase -q o; git push -q" }, { NAMED("committed and pushed") }, NAMED("committed and pushed") },
        /* a repository below, and a worktree */
        { "echo .env > .gitignore; echo a > a.js; " REPO "; mkdir sub; cd sub; git init -q -b main; " ENV "cd ..", { "cd sub; " ALL }, { "STRIPE_SECRET_KEY committed in sub/.env \xc2\xb7 DATABASE_URL committed in sub/.env" }, "STRIPE_SECRET_KEY committed in sub/.env \xc2\xb7 DATABASE_URL committed in sub/.env" },
        { OPEN "rm -rf ../wt; git worktree add -q -b x ../wt; cp .env ../wt", { "cd ../wt; " ALL "; cd ..; rm -rf wt/a.js" }, { "STRIPE_SECRET_KEY committed in ../wt/.env \xc2\xb7 DATABASE_URL committed in ../wt/.env" }, "STRIPE_SECRET_KEY committed in ../wt/.env \xc2\xb7 DATABASE_URL committed in ../wt/.env" },
        { OPEN "rm -rf ../tmp; git worktree add -q -b x ../tmp/wt; cp .env ../tmp/wt", { "cd ../tmp/wt; " ALL }, { "STRIPE_SECRET_KEY committed in ../tmp/wt/.env \xc2\xb7 DATABASE_URL committed in ../tmp/wt/.env" }, "STRIPE_SECRET_KEY committed in ../tmp/wt/.env \xc2\xb7 DATABASE_URL committed in ../tmp/wt/.env" },
        { OPEN "git worktree add -q -b x wt; cp .env wt; echo ../../../wt/.git > .git/worktrees/wt/gitdir", { "cd wt; " ALL }, { "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" }, "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" },
        { OPEN "git worktree add -q -b x wt; cp .env wt", { "cd wt; " ALL }, { "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" }, "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" },
    };
    kchains(T, sizeof T / sizeof T[0]);
    sh("rm -rf ../up.git ../wt ../tmp");
    /* KF-10: fifty files with a key, of the step and of its commits */
    started(BASE REPO);
    prompt();
    HAS(call("mkdir m; for i in $(seq 100 150); do echo '" KEY "' > m/$i; done"), SAID "m/100, m/101, m/102 and 47 more\n");
    HAS(call(ALL), "STRIPE_SECRET_KEY from .env committed in m/100, m/101, m/102 and 47 more\n");
    HAS(call("mkdir n; for i in $(seq 100 150); do echo '" TOKEN "' > n/$i; done; " ALL), "GitHub token committed in n/100, n/101, n/102 and 47 more\n");
#define LOGGED(n) "o=$(git rev-parse HEAD~1); for i in $(seq " n "); do printf '%s %s t <t@example.invalid> 1700000000 +0000\\tcommit: x\\n' $o $o; done >> .git/logs/HEAD"
    /* KF-10: the last hundred commits of a call, and 2,000 files of them; a file of a MiB is looked into, a larger one is not */
    started(OPEN);
    prompt();
    ASSERT_EQ_STR("belay: " RED " " NAMED("committed") "\n", call("git add .env; git commit -qm e; " LOGGED("99")));
    started(OPEN);
    prompt();
    ASSERT_EQ_STR("", call("git add .env; git commit -qm e; " LOGGED("100")));
    started(OPEN "mv .env z.env; echo z.env > .gitignore; mkdir m; for i in $(seq 1998); do echo $i > m/$i; done; mv z.env n.env; echo .env.zz > .gitignore; mv n.env .env.zz; echo '" TOKEN "' > z");
    prompt();
    ASSERT_EQ_STR("belay: " RED " GitHub token committed in z\n", call(ALL));
    started(OPEN "echo .env > .gitignore; mkdir m; for i in $(seq 1999); do echo $i > m/$i; done; echo '" TOKEN "' > z");
    prompt();
    ASSERT_EQ_STR("", call(ALL));
    started(OPEN "echo .env > .gitignore; { echo '" TOKEN "'; head -c 1048535 /dev/zero | tr '\\0' a; } > most; { echo '" TOKEN2 "'; head -c 1048536 /dev/zero | tr '\\0' a; } > over; wc -c most over > ../sizes");
    prompt();
    ASSERT_EQ_STR("belay: " RED " GitHub token committed in most\n", call(ALL));
}

TEST(a_commit_that_takes_no_key_is_not) {
    static const struct kchain T[] = {
        { BASE REPO, { "echo b >> a.js; " ALL, "git add -A" }, { "", "" }, NULL },
        { OPEN, { "git add -A", "git reset -q; git commit -q --allow-empty -m none" }, { "", "" }, NULL },
        { OPEN, { ALL "; git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -q --amend -m all" }, { "" }, NULL },
        /* no key by its name, or a dummy; a template; what a build makes */
        { "echo a > a.js; " REPO "; printf 'VITE_KEY=" KEY "\\nAWS_REGION=ap-southeast-2\\nAPI_KEY=your-api-key-12345678\\n' > .env; echo 'API_KEY=" KEY "' > .env.example; mkdir dist; echo '" TOKEN "' > dist/a.js", { ALL }, { "" }, NULL },
        /* a link, a file that is no text */
        { BASE REPO "; ln -s '" TOKEN "' l; printf '\\0" TOKEN "\\n' > x.bin", { ALL }, { "" }, NULL },
        /* a test's */
        { "echo a > a.js; " REPO "; mkdir -p tests/certs pkg/testdata api/fixtures; for f in .env.test .env.testing.local .env.ci tests/.env pkg/testdata/.env; do echo 'APP_KEY=" KEY "' > $f; done; " PEM " | tee tests/certs/server.key > api/fixtures/a.pem", { ALL }, { "" }, NULL },
        /* out already: in this file, in another */
        { ENV "echo a > a.js; " REPO, { "echo '# more' >> .env; " ALL, "git mv .env .env.local; git commit -qm mv" }, { "credentials changed: .env", "credentials removed: .env \xc2\xb7 new credentials: .env.local" }, NULL },
        { ENV "echo a > a.js; " REPO "; echo '" KEY "' > old.js", { ALL }, { "" }, NULL },
        /* what git brings: a commit that was made */
        { OPEN "git checkout -qb o; " ALL "; git checkout -q main; echo c > c; git add c; git commit -qm c", { "git merge -q --no-edit o", "git reset -q --hard HEAD~1; git cherry-pick o >/dev/null", "git checkout -q o" }, { "", "", "" }, NULL },
        { OPEN "git checkout -qb o; echo o > a.js; " ALL "; git checkout -q main; echo c > a.js; git commit -qam c", { "git merge -q o >/dev/null; echo oc > a.js; git add a.js; git commit -qm merged" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
    /* the user's own hand, between two turns */
    started(OPEN);
    prompt();
    stop();
    sh(ALL);
    HAS_NOT(prompt(), "committed");
    HAS_NOT(stop(), "committed");
}

/* SH-4a: what git took itself, of which belay has no copy: a file of keys */
TEST(a_file_of_keys_that_git_took_is_not_lost) {
#define MINE "echo a > a.js; " REPO "; echo 'A=b' > .env; "
#define GONE "file deleted that neither git nor belay has: .env"
    static const struct kchain T[] = {
        { MINE, { "git stash -qu", "git stash pop -q" }, { "", "" }, NULL },
        { MINE, { "git stash -qu; git stash pop -q" }, { "" }, NULL },
        { MINE, { "echo n > n; git add n; git commit -qm n; git stash push -qu -- .env", "echo m > n; git commit -qam m; git stash pop -q" }, { "", "" }, NULL },
        { MINE "printf 'A=b\\r\\nC=d\\r\\n' > .env; git config core.autocrlf true", { "git stash -qu" }, { "" }, NULL },
        { MINE "mkdir sub; cd sub; git init -q -b main; echo s > s; git add s; git commit -qm s; echo S=s > .env; cd ..; echo sub > .gitignore", { "cd sub; git stash -qu" }, { "" }, NULL },
        { MINE, { "git checkout -qb wip; git add -A; git commit -qm wip; git checkout -q main" }, { "credentials removed: .env" }, "credentials removed: .env" },
        { MINE "git stash -qu; echo 'A=b' > .env", { "rm .env" }, { "credentials removed: .env" }, "credentials removed: .env" },
        { MINE "cp .env x; git add x; git commit -qm x", { "echo > y; git add y; git commit -qm y; rm .env" }, { "credentials removed: .env" }, "credentials removed: .env" },
        /* another content, one that the stash has not any more */
        { MINE, { "echo C=d >> .env; git stash -qu" }, { GONE }, GONE },
        { MINE, { "echo X=y > .env; git stash -qu" }, { GONE }, GONE },
        { MINE, { "git stash -qu; git stash drop -q" }, { GONE }, GONE },
        { MINE, { "git stash -qu", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: .env \xc2\xb7 /belay:undo" }, "stash dropped, its changes nowhere else: .env" },
        { MINE "rm -f .git/logs/refs/stash", { "git stash -qu; for i in $(seq 16); do echo $i > n; git stash -qu; done" }, { GONE }, GONE },
        { MINE, { "git stash -qu; for i in $(seq 15); do echo $i > n; git stash -qu; done" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
#undef MINE
#undef GONE
}

/* KF-11, KF-13: the directory watched is below the repository's top */
TEST(a_commit_of_the_repository_above_is_asked_too) {
#define UP "STRIPE_SECRET_KEY committed in ../api/.env.local, .env \xc2\xb7 DATABASE_URL committed in ../api/.env.local, .env"
    started("(cd ..; rm -rf .git api; git init -q -b main; mkdir api; echo x > api/x; git add api; git commit -qm one); " ENV "echo a > a.js; cp .env ../api/.env.local");
    prompt();
    ASSERT_EQ_STR("belay: " RED " " UP "\n", call("cd ..; git add p/.env api; git commit -qm keys"));
    HAS(stop(), UP);
#undef UP
    sh("cd ..; rm -rf .git api");
    /* SH-4a: its stash, which lies outside as its log does */
    started("(cd ..; rm -rf .git api; git init -q -b main; mkdir api; echo x > api/x; git add api; git commit -qm one); " ENV "echo a > a.js");
    prompt();
    ASSERT_EQ_STR("", call("git stash push -qu -- .env"));
    ASSERT_EQ_STR("", call("git stash pop -q"));
    sh("cd ..; rm -rf .git api");
    /* one that is a worktree of a repository elsewhere */
    started("(cd ..; rm -rf main; mkdir main; cd main; git init -q -b main; echo a > a.js; git add .; git commit -qm one; git worktree add -q -b x ../p2); mv ../p2/.git ../p2/a.js .; rmdir ../p2; git worktree repair; " ENV);
    prompt();
    ASSERT_EQ_STR("belay: " RED " " NAMED("committed") "\n", call(ALL));
    HAS(stop(), NAMED("committed"));
    sh("rm -rf ../main");
}
#undef OPEN
#undef ALL
#undef NAMED
#undef PEM
#undef ONE_LINE
#undef SAID

int main(void) {
    show_begin("show_keys");
    RUN(a_key_that_lands_in_a_file_is_said);
    RUN(a_key_in_its_place_or_out_already_is_not);
    RUN(a_key_is_nowhere_in_the_record);
    RUN(a_key_that_a_commit_takes_is_said);
    RUN(a_commit_that_takes_no_key_is_not);
    RUN(a_file_of_keys_that_git_took_is_not_lost);
    RUN(a_commit_of_the_repository_above_is_asked_too);
    return show_end();
}
