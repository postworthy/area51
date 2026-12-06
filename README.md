# AREA51

![AREA51 pixel-art wordmark with a UFO beam forming the second A](docs/branding/AREA51-logo.png)

[Play the logo animation](docs/branding/AREA51-logo-animated.gif)

**Your mission. Their assignment.**

AREA51 is a Rust harness for running independently isolated workers with narrowly scoped access. The current synthetic build supports a local Director terminal console, a Program and Cell catalog, Archive browsing, and tested native and contractor fixture runs on Linux x86-64 and Apple silicon. Protected execution is disabled.

The same signed `04aa4ec2` source passed the installed qualification on Linux x86-64 and Apple silicon. To start a first-use session from a verified installation, keep Director state outside the checkout and installation. From this checkout on the verified Linux host, the retained first-use executable is `./target/04aa4ec2-linux-ready/area51`. Use the absolute path to your own installed executable if different. [Signed package evidence](SECURITY_TEST_REPORT.md#verified-04aa4ec2-pair)

```sh
a51=./target/04aa4ec2-linux-ready/area51
umask 077
work=$(mktemp -d /tmp/area51-first-use.XXXXXX)
state="$work/state"
"$a51" init "$state"
"$a51" director console "$state"
```

This is a temporary first-use workspace. Choose a persistent private location outside the checkout for state you intend to keep. The console starts without an account or an active worker.

For this checkout, the newer Linux `112abb46` payload is at `./target/112abb46-linux-offline-staging-guarded/area51` if the qualification artifacts are present. The signed pair passed the full installed synthetic smoke on Linux and Apple silicon. The retained Linux binary also passed the Director console and Three Locks repository walkthrough independently. Use it within the same small, non-sensitive Linux scope. This evidence does not qualify protected operation or a live managed account. [Signed pair](SECURITY_TEST_REPORT.md#verified-112abb46-pair) · [Exact Linux first-use evidence](SECURITY_TEST_REPORT.md#current-linux-first-use-on-112abb46)

The current signed Linux and Apple-silicon builds passed the Three Locks repository pilot with deterministic synthetic inputs and matching results. The earlier signed Linux `63286250` build also passed Three Locks with explicitly authorized live inference. You can use the tested workflow on a small, non-sensitive Linux checkout. Protected work and live managed accounts require separate qualification. [Operator workflow](OPERATOR_RUNBOOK.md#run-a-reviewed-repository-assignment-on-linux) · [Current pilot](SECURITY_TEST_REPORT.md#signed-candidate-three-locks-first-use-pilot) · [Historical live pilot](SECURITY_TEST_REPORT.md#three-locks-linux-live-pilot-pass)

For a local build from source:

```sh
./build.sh
./target/area51-bundle/area51 doctor
```

Run `area51 init` before opening the default Director console with `area51`. Use the built executable's path if it is outside your `PATH`.

### Director assistant

Running `area51` opens the Director transcript and composer. The welcome screen shows the Midnight Phosphor alien on compact terminals. When the artwork area has at least 96×22 cells, it randomly shows the alien or the alternate AREA51 logo. Click either to play its own animation, or start typing right away. Use `/status` for the selected model route, execution mode, and privacy details. The status card stays private. Click its header to expand or collapse it, or press F4 to toggle the latest card. `/status EXECUTION` still opens a specific execution's status.

Type `/ai` with no arguments to check for a signed-in Codex or Claude Code on your PATH. Choose `/ai use codex` or `/ai use claude` if offered, then keep chatting in the HUD. The official CLI runs headlessly with its own login. Only the newly selected chat and a built-in public command reference are provided. Director command results are not included, and the model cannot invoke or approve Director operations. These routes are not protected workers.

| Route | Console command | Requirement |
| --- | --- | --- |
| Local | `/ai local MODEL [127.0.0.1:PORT]` | A running OpenAI-compatible server on loopback. Default port 11434 works with Ollama. |
| OpenAI | `/ai openai MODEL` | `OPENAI_API_KEY` in the AREA51 process environment. |
| Anthropic | `/ai anthropic MODEL` | `ANTHROPIC_API_KEY` in the AREA51 process environment. |
| OpenRouter | `/ai openrouter AUTHOR/MODEL` | `OPENROUTER_API_KEY` in the AREA51 process environment. |

Type a question or use `/ask TEXT`. Enter sends, Alt+Enter adds a line, and pasting puts text in your draft without sending it. Use Tab to complete a slash command, the mouse wheel or Page Up and Page Down to scroll the chat, F1 for the field guide, and Ctrl+C or `/quit` to exit. You can keep composing while a reply streams. Scrolling up holds your place until you send a new message. The assistant can draft code, patches and commands for you to review. Use `/ai-save FILE` to save a reviewed reply as a new file. The assistant cannot read files, run commands, or approve operations itself. Director commands such as `/mission` and their results stay out of model context. Do not paste Director-only material or credentials. Use `/ai clear` to clear conversation history or `/ai off` to return to private mode. Cloud routes use API keys, not existing CLI subscription logins.

Use `NO_COLOR=1 area51` for a monochrome HUD or `area51 director console --plain` for the line-oriented console.

Use `/help contractors` in the console or `area51 contractor help` in your shell for the current isolated Contractor workflow. On local model routes the Director assistant has public help lookup by default. With a tool-capable model, it can search the shipped manual, look up command syntax, and read built-in workflow skills. The prompt teaches discovery without embedding the walkthrough. Help lookup cannot run commands or access private files or run state. Use `/status` to see whether lookup is enabled. If your local model does not support tools, use `/ai help-tools off` to make the saved route text-only. Use `/ai help-tools on` to re-enable lookup.

The HUD shows activity while waiting for a model, receiving provider-reported thinking, or streaming a reply. Thinking sections start collapsed. Click a thinking header to toggle it. **F2** toggles the selected section and **F3** selects an earlier one. Thinking is displayed only when the provider exposes it and is not saved in the chat or sent back on follow-up turns. Use `/ai thinking on` to request thinking for a supported model and `/ai thinking off` to restore provider defaults. Claude Code uses its own thinking settings.

AREA51 remembers the selected AI route for this Director state. Ctrl+C and `/quit` close the HUD without disconnecting that route for the next launch. The next chat starts empty, and `/ai off` forgets the selection. A missing or changed credential or CLI account leaves the HUD private until you select a route again.

On a verifiable route, submitted messages are saved under your private Director state before inference. A message without a finished reply stays visible on resume and is not automatically sent again. In the chat composer, Up and Down recall your sent messages. Down past the latest message restores your unsent draft. Use `/new` to start fresh without deleting the current chat. Use `/resume` to browse recent chats with the arrow keys and Enter, or `/resume ID` to open a listed chat directly. Resume requires the original route and account and uses the chat's saved system prompt. Private Director commands and their results are not saved as chat.

Use `/prompt` to read the effective system prompt. To change it, run `/prompt export FILE`, edit that file, then enter `/prompt edit FILE`. AREA51 previews the exact proposed prompt and gives you a confirmation code. `/prompt confirm CODE` applies the change and starts a fresh chat. `/prompt reset` previews the built-in prompt, and `/prompt cancel` discards a pending edit. Only include material you’re willing to send to the selected model.

[Read the Linux manual](docs/man/man1/area51.1) with `man -l docs/man/man1/area51.1` from the checkout. It includes a first synthetic run, operator workflows, and the command reference.

[Build and run the qualification experiment](INSTALLATION.md) · [Operator workflows](OPERATOR_RUNBOOK.md) · [Current evidence](SECURITY_TEST_REPORT.md) · [Product scope](PRODUCT_SPEC.md)
