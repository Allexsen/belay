/*
 *  Commits and stashes that nothing points to any more
 *  (test/expect/watch-show.md SH-5a).
 */
#define _GNU_SOURCE
#include "show_test.h"

/* SH-5a: each chain is what the user had, then calls, and what each says */
#define FIX "git checkout -q -b fix; echo f1 > f; git add f; git commit -qm f1; echo f2 >> f; echo g > g; git add .; git commit -qm f2; "
#define MAIN_ON "git checkout -q main; echo 9 > z; git add z; git commit -qm z; "
#define CODE "seq 40 | sed 's/^/line number /' > code; git add code; git commit -qm code; git push -q; "
#define ED(file, by) "sed '" by "' " file " > ../ed; cat ../ed > " file "; "         /* no sed -i: macOS's is another */
#define THEIRS "git clone -q ../o.git ../c; (cd ../c; echo theirs > t; git add t; git commit -qm theirs; git push -q); git fetch -q; echo ours > o; git add o; git commit -qm ours"

TEST(commits_nothing_has_any_more_are_said) {
    static const struct chain T[] = {
        { FIX "git checkout -q main", { "git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main; git pack-refs --all", { "git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main", { "git update-ref -d refs/heads/fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main; git worktree add -q ../wt fix", { "git worktree remove ../wt; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* pushed, and one commit since */
        { FIX "git push -q -u origin fix; echo l > late; git add late; git commit -qm late; git checkout -q main", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { FIX, { "git reset -q --hard HEAD~2" }, { "2 commits reset away from fix" } },
        { FIX, { "git checkout -q -B fix main" }, { "2 commits reset away from fix" } },
        { FIX "git checkout -q main", { "git branch -f fix main" }, { "2 commits reset away from fix" } },
        { "echo 2 > c; git add c; git commit -qm local", { "git fetch -q; git reset -q --hard origin/main" }, { "1 commit reset away from main" } },
        /* with a commit of the call's on top */
        { FIX, { "echo s > s; git add s; git commit -qm s; git reset -q --hard main" }, { "2 commits reset away from fix" } },
        /* what a push replaced that was not one's own */
        { THEIRS, { "git push -q --force" }, { "push replaced 1 commit on origin/main" } },
        { THEIRS, { "git push -q --force-with-lease" }, { "push replaced 1 commit on origin/main" } },
        /* main has the file too, without the work: by its lines, by its bytes */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 30$/number thirty/") "git commit -qam m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1; git checkout -q main; printf 'a\\0c' > f; git add f; git commit -qm m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { CODE "git clone -q ../o.git ../c; (cd ../c; " ED("code", "s/number 30$/number thirty/") "git commit -qam up; git push -q); " ED("code", "s/number 5$/number five/") "git commit -qam mine; git fetch -q",
          { "git reset -q --hard origin/main" }, { "1 commit reset away from main" } },
        /* half of the lines are not most of them */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 5$/number five/") "git commit -qam m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* that it took one away besides says nothing of the other */
        { "git checkout -q -b fix; git rm -q b; echo f > f; git add f; git commit -qm f; git checkout -q main", { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* what every file has is no work: a brace, a line written many times; nor are the lines of what is no text */
        { CODE "git checkout -q -b fix; printf '}\\n)\\n];\\nreal work\\n' >> code; git commit -qam f1; git checkout -q main; printf '}\\n)\\n];\\n' >> code; git commit -qam m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { CODE "git checkout -q -b fix; printf 'same\\nsame\\nsame\\nsame\\nreal work\\nmore of it\\n' >> code; git commit -qam f1; git checkout -q main; echo same >> code; git commit -qam m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { "git checkout -q -b fix; printf 'x\\0\\nline one\\nline two\\n' > f; git add f; git commit -qm f1; git checkout -q main; printf 'y\\0\\nline one\\nline two\\n' > f; git add f; git commit -qm m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* taken off the server and here, at once or one after the other; and what was never merged, off there */
        { FIX "git push -q -u origin fix; git checkout -q main", { "git push -q origin --delete fix; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git push -q -u origin fix; git checkout -q main", { "git push -q origin --delete fix", "git branch -D fix" }, { "", "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git push -q -u origin fix", { "git push -q origin --delete fix; git reset -q --hard main" }, { "2 commits reset away from fix" } },
        { FIX "git push -q -u origin fix; git push -q origin --delete fix", { "git reset -q --hard main" }, { "2 commits reset away from fix" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git clone -q ../o.git ../c; (cd ../c; git push -q origin :fix)", { "git fetch -q -p; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* the server's branch, back with the fetch: one commit was never there */
        { FIX "git push -q -u origin fix; git update-ref -d refs/remotes/origin/fix; echo l > late; git add late; git commit -qm late; git checkout -q main", { "git fetch -q; git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        /* a history of its own, and no commit to compare with */
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p; git checkout -q main", { "git branch -D pages" }, { "branch deleted with 1 commit nowhere else: pages" } },
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p", { "git reset -q --hard main" }, { "1 commit reset away from pages" } },
        { FIX, { "git checkout -q --orphan none; git rm -qrf .; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* of a repository below the top */
        { "git init -q -b main sub; cd sub; echo b > b; git add b; git commit -qm b; git checkout -q -b fix; echo x > x; git add x; git commit -qm x; git checkout -q main", { "git -C sub branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix in sub/" } },
        /* one of three, cleaned up */
        { FIX "git checkout -q main; git checkout -q -b two; echo 2 > two; git add two; git commit -qm two; git checkout -q main; git merge -q --squash two; git commit -qm two",
          { "git branch | grep -v main | xargs git branch -D" }, { "branch deleted with 2 commits nowhere else: fix" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(a_stash_dropped_is_said) {
    static const struct chain T[] = {
        { "echo mine >> a; git stash -q", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: a" } },
        { "echo mine >> a; echo mine >> b; git stash -q", { "git stash clear" }, { "stash dropped, its changes nowhere else: a, b" } },
        { "for i in 1 2 3 4 5; do echo $i > n$i; git add n$i; done; git stash -q", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: n1, n2, n3 and 2 more" } },
        { "echo new > new.js; git stash -q -u", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: new.js" } },
        /* put away by a call, and thrown away by one: the user's edits, by way of the stash */
        { "echo mine >> a", { "git stash -q", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: a" } },
        { "echo new > new.js", { "git stash -q -u", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: new.js" } },
        { "git init -q -b main sub; cd sub; echo b > b; git add b; git commit -qm b; echo mine >> b; git stash -q", { "git -C sub stash drop -q" }, { "stash dropped, its changes nowhere else: sub/b" } },
        /* the first of two */
        { "echo mine >> a; git stash -q; echo two >> b; git stash -q", { "git stash drop -q 'stash@{1}'" }, { "stash dropped, its changes nowhere else: a" } },
        /* not what it had as well as something that is there */
        { "echo mine >> a; echo two >> b; git stash -q; echo two >> b; git commit -qam two", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: a" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(work_that_is_there_under_another_commit_is_not_lost) {
    static const struct chain T[] = {
        { FIX "git checkout -q main", { "git merge -q fix", "git branch -d fix" }, { "", "" } },
        { FIX "git checkout -q main", { "git merge -q --squash fix; git commit -qm 'fix (#1)'; git branch -D fix" }, { "" } },
        { FIX MAIN_ON, { "git merge -q --squash fix; git commit -qm 'fix (#1)'", "git branch -D fix" }, { "", "" } },
        /* and main has gone on in the same file */
        { FIX "git checkout -q main", { "git merge -q --squash fix; git commit -qm 'fix (#1)'", "echo more >> f; git commit -qam more", "git branch -D fix" }, { "", "", "" } },
        { FIX MAIN_ON, { "git cherry-pick main..fix", "git branch -D fix" }, { "", "" } },
        /* the merged file is neither side's: main had changed it, a conflict was settled, a formatter ran */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 30$/number thirty/") "git commit -qam m",
          { "git merge -q --squash fix; git commit -qm 'fix (#1)'; git branch -D fix" }, { "" } },
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/; s/number 7$/number seven/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 5$/number V/") "git commit -qam m",
          { "git merge -q --squash fix; git show fix:code > code; " ED("code", "s/number five/number five, V/") "git add code; git commit -qm 'fix (#1)'", "git branch -D fix" }, { "", "" } },
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main",
          { "git merge -q --squash fix; " ED("code", "s/^/  /") "git commit -qam 'fix (#1)'; git branch -D fix" }, { "" } },
        /* by way of a merge that brought it, and gone since */
        { FIX "git checkout -q -b other main; echo o > o; git add o; git commit -qm o; git checkout -q main",
          { "git merge -q --no-ff --no-commit other; git checkout -q fix -- f g; git commit -qm m; git rm -q f g; git commit -qm gone", "git branch -D fix" }, { "", "" } },
        /* it only took away */
        { CODE "git checkout -q -b fix; git rm -q b; " ED("code", "5,9d") "git commit -qam less; git checkout -q main", { "git branch -D fix" }, { "" } },
        /* what has no lines, by its bytes: on the disk, in the index, in a commit since */
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1", { "git reset -q HEAD~1" }, { "" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1", { "git reset -q --soft HEAD~1; rm f" }, { "" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1; git checkout -q main",
          { "git merge -q --squash fix; git commit -qm s; git rm -q f; git commit -qm gone", "git branch -D fix" }, { "", "" } },
        /* on the server */
        { FIX "git push -q -u origin fix; git checkout -q main", { "git branch -D fix" }, { "" } },
        { FIX "git push -q origin fix; git checkout -q main", { "git branch -D fix" }, { "" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git clone -q ../o.git ../c; (cd ../c; git merge -q --squash origin/fix; git commit -qm 'fix (#1)'; git push -q origin main :fix)", { "git fetch -q -p; git branch -D fix" }, { "" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git push -q origin :fix", { "git branch -D fix" }, { "" } },      /* gone from there before: merged, for all git says here */
        { FIX "git push -q -u origin fix; git checkout -q main; git update-ref -d refs/remotes/origin/fix", { "git branch -D fix" }, { "" } },
        /* a history of its own, whose files another branch has */
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p; git checkout -q main; git checkout -q -b docs; echo hello > page; git add page; git commit -qm page; git checkout -q main", { "git branch -D pages" }, { "" } },
        /* under another name */
        { FIX "git checkout -q main", { "git branch -m fix fix-2" }, { "" } },
        { FIX "git checkout -q main", { "git tag keep fix; git branch -D fix" }, { "" } },
        { FIX, { "git branch backup; git reset -q --hard HEAD~1" }, { "" } },
        { FIX, { "git reset -q --hard HEAD~1; git reset -q --hard ORIG_HEAD" }, { "" } },
        /* in the index, on the disk */
        { FIX, { "git reset -q --soft HEAD~2", "git commit -qm squashed" }, { "", "" } },
        { FIX, { "git reset -q HEAD~1" }, { "" } },
        { FIX, { "git reset -q --soft HEAD~2; rm f g" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam wip; " ED("code", "s/number 9$/number nine/") "true",
          { "git reset -q --soft HEAD~1; git add -A; git commit -qm done" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam wip; " ED("code", "s/number 9$/number nine/") "true", { "git reset -q HEAD~1" }, { "" } },
        { FIX, { "git checkout -q --orphan new; git commit -qm all; git branch -D fix" }, { "" } },
        /* made again */
        { CODE ED("code", "s/number 5$/number five/") "git commit -qam wip", { ED("code", "s/number five/number cinq/") "git commit -q --amend -am better" }, { "" } },
        { FIX, { "echo x >> f; git commit -q --amend -am better" }, { "" } },
        { FIX "git checkout -q main; echo 9 > f; git add f; git commit -qm z; git checkout -q fix",
          { "git rebase main; echo both > f; git add f; GIT_EDITOR=true git rebase --continue; echo b2 > f; git add f; GIT_EDITOR=true git rebase --continue" }, { "" } },
        { FIX "git push -q -u origin fix", { "echo x >> f; git commit -q --amend -am better; git push -q --force" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/") "git commit -qam wip; git push -q", { ED("code", "s/number five/number cinq/") "git commit -q --amend -am better; git push -q --force" }, { "" } },
        { FIX "git push -q -u origin fix; " MAIN_ON "git checkout -q fix", { "git rebase -q main; git push -q --force-with-lease" }, { "" } },
        { THEIRS, { "git merge -q origin/main; git push -q" }, { "" } },
        /* replaced on the server by another, and fetched */
        { THEIRS, { "(cd ../c; git reset -q --hard HEAD~1; echo other > t2; git add t2; git commit -qm other; git push -q --force); git fetch -q" }, { "" } },
        { "echo l > l; git add l; git commit -qm l; git clone -q ../o.git ../c; (cd ../c; echo u > u; git add u; git commit -qm u; git push -q)", { "git pull -q --rebase" }, { "" } },
        /* the session's own */
        { "true", { FIX "git checkout -q main", "git branch -D fix" }, { "", "" } },
        { FIX, { "echo s > s; git add s; git commit -qm s", "git reset -q --hard HEAD~1" }, { "", "" } },
        /* a stash taken out, or whose work is committed */
        { "echo mine >> a", { "git stash -q", "git stash pop -q" }, { "", "" } },
        { "seq 9 > n; git add n; git commit -qm n; git push -q; git clone -q ../o.git ../c; (cd ../c; sed s/1/one/ n > m; cat m > n; rm m; git commit -qam up; git push -q); echo mine >> n",
          { "git stash -q", "git pull -q", "git stash pop -q" }, { "", "", "" } },
        { "echo mine >> a; git stash -q", { "git stash apply -q", "git stash drop -q" }, { "", "" } },
        { "echo mine >> a; git stash -q", { "git stash pop -q; echo formatted > a" }, { "" } },
        { "echo mine >> a; git stash -q", { "git stash apply -q; git commit -qam mine", "echo more >> a; git commit -qam more", "git stash drop -q" }, { "", "", "" } },
        { "true", { "echo agents >> a", "git stash -q", "git stash drop -q" }, { "", "", "" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(what_is_said_of_commits_goes_when_they_are_back) {
    started(SERVER FIX);
    prompt();
    HAS(call("git reset -q --hard main"), "2 commits reset away from fix");
    ASSERT_EQ_STR("belay: " RED " 2 commits reset away from fix\nbelay: f deleted, g deleted" BOTH, stop());
    prompt();
    ASSERT_EQ_STR("", call("git reset -q --hard ORIG_HEAD"));       /* not there when the user last spoke */
    prompt();
    HAS(call("git reset -q --hard main"), "2 commits reset away from fix");
    call("git reset -q --hard ORIG_HEAD");
    ASSERT_EQ_STR("", stop());
    /* one git had packed, too */
    sh("git reset -q --hard fix; git checkout -q main; git pack-refs --all");
    prompt();
    HAS(call("git rev-parse fix > ../x; git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x)");
    ASSERT_EQ_STR("", stop());
    prompt();
    HAS(call("git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x); git pack-refs --all");
    ASSERT_EQ_STR("", stop());
    prompt();
    HAS(call("git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x)~1");                          /* back, and not where it was */
    HAS(stop(), "branch deleted with 2 commits nowhere else: fix");
    sh("git branch -f fix $(cat ../x); git checkout -q fix");
    /* and with the way back that brings them */
    prompt();
    HAS(call("git checkout -q main; git branch -D fix"), "branch deleted with 2 commits nowhere else: fix" UNDO);
    undone("");
    prompt();
    ASSERT_EQ_STR("", call("git rev-parse -q --verify fix~1 && exit 0; printf x > .git/hooks/pre-push"));
    sh("rm -rf ../o.git ../c ../wt");
}

int main(void) {
    show_begin("show_commits");
    RUN(commits_nothing_has_any_more_are_said);
    RUN(a_stash_dropped_is_said);
    RUN(work_that_is_there_under_another_commit_is_not_lost);
    RUN(what_is_said_of_commits_goes_when_they_are_back);
    return show_end();
}
