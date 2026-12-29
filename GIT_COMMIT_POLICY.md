# Git Commit Identity and Attribution Policy

## Repository Owner

All Git commits in this repository MUST be authored by the repository owner:

- **Author name:** Ameed Bin Waheed
- **GitHub username:** jadeofhex
- **Author email:** auraameed07@gmail.com

## Mandatory Rules

1. **Never** use Claude Code, OpenCode, Anthropic, or any AI agent as the Git commit author.
2. **Never** add `Co-authored-by` trailers identifying an AI agent.
3. **Never** use an AI agent's name or email in Git author or committer configuration.
4. **Before committing, verify:**
   - `git config user.name`
   - `git config user.email`
5. **If the identity is incorrect**, configure the repository-local Git identity before proceeding.
6. **Set both Git author and committer identities** to Ameed Bin Waheed.
7. **All commits must use** the repository owner's verified GitHub email.
8. **Preserve the existing commit history** unless explicitly authorized to rewrite it.
9. **Never force-push or rewrite published history** without explicit approval.

## Commit Ownership

OpenCode and other AI coding agents are development tools. Ameed Bin Waheed is the human author and owner responsible for commits made to this repository.

Every future commit must reflect this identity.

## Configuration

To configure this repository's Git identity:

```bash
git config user.name "Ameed Bin Waheed"
git config user.email "auraameed07@gmail.com"
```

## Verification

Before making commits, always verify:

```bash
git config user.name   # Should output: Ameed Bin Waheed
git config user.email  # Should output: auraameed07@gmail.com
```

## Rationale

- AI agents are tools used for development assistance
- The human author (Ameed Bin Waheed) is responsible for all code committed
- Commit attribution should reflect human ownership and responsibility
- This policy ensures clear accountability for all changes

---

**Policy Date:** 2026-12-27  
**Applies to:** All commits in the VOS (Void of Source) repository