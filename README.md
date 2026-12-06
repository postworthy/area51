<p align="center">
  <img src="docs/branding/AREA51-logo.png" width="760" alt="AREA51 pixel-art wordmark with a UFO beam forming the second A">
</p>

<p align="center"><strong>Your mission. Their assignment.</strong><br>
<sub>FILE A51-001 · DIRECTOR EYES ONLY · PUBLIC RELEASE COPY</sub><br>
<a href="docs/branding/AREA51-logo-animated.gif">View the intercepted transmission</a></p>

# AREA51

> **Subject — We didn’t build the intelligence. We built the hangar.**
>
> The first mistake was assuming the alien intelligence would arrive in a saucer. It came in through an API. The second was giving it the keys to the whole facility.
>
> The revised protocol is simple. You keep the mission. Each operative gets an assignment. Nothing crosses a clearance line just because a model asks nicely.

**AREA51 is a mission-control harness for AI work.** Bring Codex, Claude, a model through OpenRouter, or an intelligence running on hardware you own. Use the **Agentic Director** to plan at the console, then send approved Assignments to isolated workers. Change the model without changing who has authority. Keep the mission, its records, and the final call in human hands.

## The Agentic Director

This is the seat that makes the rest of the facility usable. Open `area51` and brief the assistant in your own words. Ask it to map dependencies, turn a messy request into a set of Assignments, or draft the commands you’ll review before launch. Chat and private controls share a screen, not a model context. A tool-capable local model can even consult the shipped manual and workflow guides from the console.

**Choose who answers the radio.** If AREA51 detects a signed-in Codex or Claude Code CLI, it can use that CLI behind the scenes. You keep talking in the AREA51 console. Prefer an API or a model you host yourself? Change the route, not the console.

| Director chat route | Inside the console | What you need |
| --- | --- | --- |
| Existing Codex or Claude Code login | `/ai`, then `/ai use codex` or `/ai use claude` if offered | The corresponding signed-in CLI on `PATH` |
| Ollama or another compatible local server | `/ai local MODEL` or `/ai local MODEL 127.0.0.1:PORT` | A loopback OpenAI-compatible endpoint. The default port is `11434`. |
| OpenAI | `/ai openai MODEL` | `OPENAI_API_KEY` in the process environment |
| Anthropic | `/ai anthropic MODEL` | `ANTHROPIC_API_KEY` in the process environment |
| OpenRouter | `/ai openrouter AUTHOR/MODEL` | `OPENROUTER_API_KEY` in the process environment |

Try asking: **“Turn this brief into independent Assignments. Show me where the workers need to exchange information and what I’d have to approve before launch. Use the AREA51 manual if you need it.”**

Use `/status` to inspect the current route, `/new` and `/resume` to manage chats, and `/ai off` to disconnect the assistant. The HUD streams replies where supported, and its welcome artwork is clickable. Go ahead. Click the alien.

**The boundary.** Private slash commands and their results stay out of model chat. The assistant can draft and consult public help, but it cannot inspect private Director state, run commands, or approve Assignments. Text you submit in chat goes to the route you selected. The Director's chat login does **not** configure or authorize isolated workers.

## Beyond the blast door

Ordinary coding assistants sit in a workspace. AREA51 gives you a facility. Put independent work in separate **Cells**, brief each worker with just what it needs, and bring approved results together without handing any one model the whole project. On supported Linux and Mac hosts, workers run in separate Linux microVMs.

| In the facility | What it gets you |
| --- | --- |
| **Program → Cell → Assignment** | Split a mission into work that can proceed independently. Each Assignment has an explicit brief, approved inputs, and bounded capabilities. Sharing a Cell doesn’t automatically grant access. |
| **Operatives and Contractors** | Run AREA51’s native agent loop or bring a supported external coding harness into its own guest. Neither inherits your Director chat session. |
| **Clearance and the Archive** | Review exactly what can cross a Cell boundary. Keep the useful findings after the workers are gone without giving the next worker your entire Archive. |
| **Assembly and the Operations Log** | Bring approved artifacts together in a separate environment. See what ran, what was shared, and what the facility refused. |

The point isn’t to make an AI promise it won’t open a door. It’s to give it only the doors it needs.

## Open the console

The Functional MVP was verified on **Linux x86-64** and **Apple-silicon macOS**. Start from a reviewed source checkout.

- **Linux** needs Git, curl, Clang, the system linker, and static C development files. Running guests requires access to `/dev/kvm`.
- **Apple silicon** needs Git, curl, Xcode Command Line Tools, LLD, and XZ. The build signs the local executable for Apple's Hypervisor framework.

```sh
./build.sh
./target/area51-bundle/area51 doctor
./target/area51-bundle/area51 init
./target/area51-bundle/area51
```

`build.sh` provisions the pinned Rust toolchain if needed and places the native executable and guest runtime in `target/area51-bundle/`. The console opens without a model account. Once inside, type `/help` for the workflows or `/ai` to connect a chat model. [Full build and verified package installation instructions](INSTALLATION.md)

### Test the hangar without a model account

From the same checkout, this smoke boots synthetic workers, exercises the local broker, and tears the guests down. It does not call a model provider.

```sh
./target/area51-bundle/area51 poc run \
  ./target/area51-bundle/runtime \
  ./target/area51-bundle/area51-worker
```

Next, try **Three Locks**, a playable synthetic project that uses three Cells, controlled information exchange, and a separately reviewed integration. [Three Locks walkthrough](fixtures/three-locks/README.md)

## Release note from the Director

The paired Functional MVP passed signed installation, the Three Locks workflow, applicable isolation and authorization checks, and encrypted backup and recovery. Live evidence covers the qualified Linux Native and Codex paths and a bounded, reviewed Claude Contractor Assignment on Apple silicon. Those are specific qualified flows, not a claim that any existing subscription or arbitrary workload can be used inside a Contractor. [Functional MVP evidence and handoff](docs/FUNCTIONAL_MVP_HANDOFF.md)

Use this milestone for small, non-sensitive work. **Protected production operation is disabled.** The memo is fiction, and AREA51 is not accredited to handle classified information. [Threat model and limits](THREAT_MODEL.md)

[Operator runbook](OPERATOR_RUNBOOK.md) · [Linux manual](docs/man/man1/area51.1) · [Architecture](ARCHITECTURE.md) · [Platform support](PLATFORM_SUPPORT.md)

<sub>END OF TRANSMISSION · Agents are disposable. Knowledge is persistent. Authority is enforced.</sub>
