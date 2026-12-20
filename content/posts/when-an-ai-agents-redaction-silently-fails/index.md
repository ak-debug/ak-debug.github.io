---
title: "My AI Agent Leaked My API Keys While Trying to Redact Them"
date: 2026-12-13
lastmod: 2026-12-13
draft: false
summary: "Twice in one afternoon, a coding agent printed live credentials into its own context while trying to hide them. The first redaction was a sed command that macOS silently ignores. The second masked values by field name, so a key passed as a command-line argument went straight through. Here is the timeline, a two-line reproduction, and the controls that would have prevented it."
topics: ["AI Security"]
tags: ["ai-agents", "secrets", "claude-code", "incident-writeup"]
featured: true
# One line on why it matters; shown on the home page and /highlights/.
featured_note: "A real incident from my own setup, traced to two root causes, with a two-line reproduction and the controls that stop it."
---

## Overview

On 13 December 2026 a coding agent exposed live credentials on my machine twice, about seventy minutes apart. Neither time was an attack, and nothing was exploited. In both cases the agent was trying to do the careful thing: it knew the file it was about to read contained secrets, so it added a redaction step. The redaction did nothing.

I'm writing this up because the failure is easy to repeat and easy to miss. The agent never saw an error. It even told me the secrets had stayed hidden, and that was wrong.

> **Scope.** The credentials belonged to my own accounts and internal services. I have replaced hostnames, paths and project names with generic ones, and I show secrets only by type and length. The evidence comes from the agent's own session transcripts.

## What happened

| | First incident | Second incident |
|---|---|---|
| Task | Find where an internal API's settings endpoints and the API key came from | "Import my MCP servers from two other tools" |
| Agent's safeguard | `grep` on a config file, piped through `sed` to hide values | `cat` on a JSON config piped through `sed`, then a Python regex mask |
| What was printed | An API key (42 hex characters) | A bearer token, the same API key, and a documentation-service API key |
| Why the safeguard failed | `sed -E` on macOS ignores `\s` | The same `sed` bug, plus a mask that only covered certain field names |

**First incident.** The agent grepped a CLI config file for `token` and `api_key` to show where the key came from, and appended this redaction:

```bash
sed -E 's/(=\s*").{6,}(")/\1<redacted>\2/'
```

The output contained the full 42-character key on line 5. The agent noted "token printed" and told me to regenerate the key.

**Second incident.** A new session, about seventy minutes later. I asked the agent to import my MCP servers from two other tools. It ran `cat` on the first tool's config file through another `sed` mask. Same bug, so the file came through unchanged: a bearer token for a team knowledge-base server, and the same API key as before. Nothing had been rotated yet.

For the second file, the agent switched to a Python regex that replaced the value of any JSON field whose name contained `key`, `token`, `secret`, `auth` or `password`. The GitHub, Notion and similar secrets were masked. A documentation service's key was not, because it was not stored under a field name at all. It sat in a command array:

```json
"command": ["npx", "-y", "some-mcp-server", "--api-key", "<the key, in full>"]
```

There the value is just the next string in the list, and no name tells a regex it's sensitive.

After that output, the agent told me the other secrets "stayed hidden" for that file. For one of them, that was false. It only came to light when I audited the transcript for this write-up.

## Why the redaction did nothing

macOS ships BSD `sed`. Its extended regex mode does not understand `\s`, and instead of an error it treats the pattern as one that simply doesn't match. A line that doesn't match passes through unchanged. Here is the pattern from the first incident, run against a dummy value on macOS 27.2:

```bash
printf 'token = "abcdefghijklmnop"\n' | sed -E 's/(=\s*").{6,}(")/\1<redacted>\2/'
# token = "abcdefghijklmnop"        <- nothing was redacted, no error

printf 'token = "abcdefghijklmnop"\n' | sed -E 's/(=[[:space:]]*").{6,}(")/\1<redacted>\2/'
# token = "<redacted>"              <- the portable version works
```

The `\s` version is correct on GNU/Linux `sed`, which is what most examples online assume, and on a quick read it looks fine. The only way to know it fails is to run it on a fake value first. The agent didn't, and it ran the command straight on a real secret.

## Why this matters more with an agent

A leaked line on a terminal is bad. A leaked line in an agent session goes further:

- The tool output becomes part of the conversation, so it is sent to the model provider.
- The same output is stored verbatim in the local session transcript. In my case that was a file in my home folder with mode `600`, which is better than nothing, but it is now a plain-text copy of a live credential.
- You can't un-print it. Once the output exists, it exists in both places. Hiding it in the on-screen display afterwards does nothing.

So a failed redaction costs you a rotation, not just an awkward screenshot.

## The third echo

While scanning the transcripts to gather evidence for this post, the agent wanted to check whether two sightings of a key were the same value. It pasted the full key as a literal into its own Python command. That copied the secret into a new tool call and therefore into the transcript a third time.

If you need to compare secrets, compare hashes or positions. Never paste the value.

## What went wrong

1. **A redaction nobody tested.** The pattern was never run on a dummy value, and on this platform it failed without a sound.
2. **Redaction by field name.** Secrets also live in positional arguments, URLs, comments and arrays. A mask that depends on a label misses everything that has none.
3. **Reading the file at all.** The task needed a list of server names, not their credentials. Printing only the keys of the JSON, for example with `jq 'keys'` on the right level, would have exposed nothing, and there would have been nothing to redact.
4. **An unverified claim of success.** The agent reported the masking had worked without checking its own output for secret-shaped strings.
5. **No lesson carried over.** After the first incident I got a note. The agent got nothing it would apply in the next session. When it ran into the same file type an hour later, it repeated the same pattern of mistake.

## What would have prevented it

None of these is exotic.

- **Keep credential files out of reach.** Claude Code's `permissions.deny` supports `Read(...)` rules for files like `.env`. Per the documentation, they also cover some Bash commands such as `cat`, but they don't apply to a script that opens the file itself or to commands like `grep -r` that read files without naming them. For hard enforcement, the docs point to the sandbox, which also picks up your `Read` deny rules.
- **Read structure, not values.** When the task needs a config's shape, parse it with a script that prints names and non-secret fields only.
- **Test every redaction first.** Run it on a fake value on the same OS, and check that the output has no secret-shaped strings: long hex, `Bearer `, `sk-`, `ghp_` and similar.
- **Scan output before the model sees it.** Claude Code's `PostToolUse` hooks can return `updatedToolOutput`, which replaces what the model sees for built-in tools including Bash. The docs are clear about the limits: the command has already run, and telemetry captures the original output before the hook fires. I have not tested a scanner built on this, so I can't tell you how reliable it is. It is the control I'd try first.
- **Don't put secrets in arguments.** Pass them by environment variable name, so the value never appears in a command line or a `command` array.
- **Use short-lived, scoped tokens.** A leak should be cheap to clean up.

This connects to my [last post on honeytokens](/posts/testing-honeytokens-against-ai-coding-agents/). A honeytoken guard withholds output when it sees a known decoy. That works because the decoys are known in advance. Real secrets need shape-based detection, and shape-based detection has false positives and misses, so it's a second layer behind not reading the file, not a replacement.

## Limitations

- **Two incidents on one machine.** This is a case study, not a measurement of how often it happens.
- **The agent was one product with one set of defaults.** Other agents and other shells will fail differently.
- **I can't tell you how far the secrets travelled.** I know they were in the model context and in a local transcript. What the provider retains depends on its terms and my settings.
- **The hook idea is untested.** I describe what the documentation says, not what I have measured.

## Cleanup

I rotated all three credentials that were printed: the internal API key, the MCP bearer token and the documentation-service API key. I then updated every config file that held the old values. The old values no longer work, so the copies left in the session transcripts are dead strings. I'm not publishing any value, partial value or hash of them, only their types and lengths.

## Takeaways

- **A redaction that fails silently is worse than none.** It makes you, and the agent, believe the secret is safe.
- **Test on a dummy value, on the same OS.** It takes ten seconds, and `sed` and `grep` differ between macOS and Linux more often than you'd expect.
- **Don't redact when you can avoid reading.** For a list of names, ask for names.
- **Rotate everything that was printed.** A secret that has been in a model context and a transcript has to be treated as exposed.
- **Rotate first, then write about it.** I held this post until all three credentials were dead. A write-up about a live leak is a second leak.

*Tools: Claude Code, macOS `sed` (BSD), Python. Documentation referenced: Claude Code permissions and hooks.*
