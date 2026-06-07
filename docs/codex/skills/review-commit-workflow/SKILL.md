---
name: prepare-review-commits
description: >
  Use when Codex needs to prepare reviewable git commits or commit messages in
  the RSE FW project, with or without submodule changes. Apply this when changes
  should be split by isolated review purpose, commit messages must be wrapped,
  submodule changes must be committed before pointer bumps, multiple submodule
  bumps should be grouped as "Build: bump submodules", branch history should be
  reviewed for cleanup before review, or merge request titles are requested.
---

# Review Commit Workflow

Use this workflow when wrapping up local changes for review in RSE FW or
similar projects.

## New Commit Workflow

1. Inspect the superproject status before staging anything. Also inspect any
   modified nested repositories or submodules.

2. Review diffs before committing. Split commits by isolated review purpose:
   framework or tooling behavior, test rewrites, CI wiring, firmware source
   changes, generated metadata, documentation, and submodule pointer bumps
   should normally be separate commits.

3. If nested repository changes exist, commit them in the nested repository
   first. Do not commit the superproject pointer bump until the nested repo is
   clean and points at the intended commit.

4. In the superproject, stage only the files for one isolated change at a time.
   Avoid mixing unrelated changes just because they are currently dirty.

5. If one or more submodule pointer bumps are needed, commit those bumps last
   in the superproject. Group multiple submodule pointer bumps into one final
   commit titled exactly `Build: bump submodules`. For a single submodule bump,
   use the title requested by the user, or choose the narrowest clear
   `Build: bump <submodule>` title.

6. Write concise commit messages. Use a short title, a blank line, a focused
   body explaining why the change is needed and what changed, and a
   `Signed-off-by` line when the repository convention requires it.

7. Keep every commit message line at or below 75 characters.
   Wrap long sentences within the same paragraph. Do not split a single
   sentence into multiple paragraphs just to satisfy the line limit.

8. Before final reporting, show the created commit order, validation run, and
   any unrelated or untracked files intentionally left untouched.

## Existing Stack Cleanup Workflow

Use this when the branch already has commits and the user wants the history made
review-ready before submission.

1. Identify the upstream base. Use the user-provided base if specified;
   otherwise default to `origin/main` and compute
   `git merge-base HEAD origin/main`.

2. Inspect the stack before rewriting anything:
   `git log --oneline --decorate --reverse <base>..HEAD`.

3. Review each commit's purpose and diff. Use `git show --stat`, `git show`,
   and path-limited diffs as needed to identify commits that should be split,
   squashed, fixed up, reworded, or reordered.

4. Decide whether cleanup is necessary. If the existing stack is already clear,
   isolated, ordered, and reviewable, report that no rewrite is needed.

5. If cleanup is needed, prepare a concrete plan before changing history:
   identify which commits remain as review commits, which commits are fixups,
   which commits should be squashed, which messages should be reworded, and
   whether any commit should be split or reordered.

6. Keep submodule pointer bump commits last in the superproject. If multiple
   submodule bumps are present, the final commit must be titled exactly
   `Build: bump submodules`.

7. Prefer autosquash naming for newly-created cleanup commits when it helps:
   `fixup! <subject>` for message-discarding fixups and `squash! <subject>`
   only when the later message should contribute to the final message.

8. Before rewriting, check `git status --short` and do not proceed with a dirty
   worktree unless the user explicitly asks to include or stash those changes.

9. Do not run `git rebase`, `git commit --amend`, `git reset`, or another
   history rewrite until the user explicitly approves the plan in that turn.

10. After rewriting, show the new stack with
   `git log --oneline --decorate --reverse <base>..HEAD` and report any tests
   or validation run.

## Guardrails

- Do not stage unrelated dirty files.
- Do not rewrite, reset, or discard user changes unless explicitly requested.
- Do not push to Gerrit, GitLab, or any remote unless the user explicitly
  asks for that specific push.
- Prefer non-interactive git commands.
- If committing would mix unrelated changes, stop and split the commit.
- If a nested repository has uncommitted changes, do not commit a superproject
  pointer bump for that repository.
- Do not run a history rewrite command such as `git rebase`, `git commit
  --amend`, or `git reset` without explicit user consent in that turn.
