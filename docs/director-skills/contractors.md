# Contractor discovery

Use this skill when the Director asks how to bring, set up, or use an isolated Codex or Claude Code Contractor. It tells you what to look up, not what this installation has provisioned.

Director chat and Contractors are separate. The Director starts Contractors through the AREA51 shell CLI, and the runtime executes in an isolated guest. Director chat does not provision a Contractor or pass it the host CLI's login, settings, or history.

## Codex setup has three distinct steps

1. **Runtime readiness.** Read [Credential-free Codex rehearsal](manual:credential-free-codex-rehearsal). The pinned Linux guest executable is bundled or imported, then checked with managed doctor. Doctor checks readiness. It does not launch an Assignment.
2. **Credential-free isolated execution.** Read [Codex Assignment review](manual:codex-assignment-review) next. Review and approve the synthetic Assignment and Contractor configuration separately. [The Contractor launch command](command:contractor run) then runs that Assignment with synthetic inference in a disposable guest. This is the actual isolated rehearsal and does not need an account.
3. **Live-account qualification.** Mention this as a separate, optional step in a setup overview. Read [live account qualification](manual:codex-contractor-live-account-qualification) only if asked about real inference, accounts, or exact qualification steps. The documented fixed Assignment 107 is a bounded Linux test using a separately authorized AREA51 inference profile. It is not the ordinary launch workflow and does not enable protected use.

For a general Codex setup question, read the first two linked sections before searching again. Skip legacy proofs and the live command sequence unless requested. Look up [the Codex import command](command:contractor import codex) when exact syntax is needed.

For Claude, read [Credential-free Claude smoke](manual:credential-free-claude-smoke) and [the Claude import command](command:contractor import claude). Do not assume the Codex Assignment or live-account workflow applies to Claude. For a real account test, read [Live Claude synthetic smoke](manual:live-claude-synthetic-smoke) and [the Claude live review command](command:contractor claude-live-preview). This is one fixed synthetic test, not the Assignment workflow. For an ordinary approved single-source Claude Assignment, use [retained Claude Assignment review](manual:retained-claude-assignment-review) and [the retained Claude Assignment preview command](command:contractor claude-assignment-preview).

For explanation-only questions, answer briefly in this order and say what has not been checked. Do not imply the diagnostic or setup ran.
