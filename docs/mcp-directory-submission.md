# Submitting Ciphey to Claude's directory

What to paste, answer and press to list Ciphey in [Anthropic's directory](https://claude.com/docs/directory/publish). It was written from their documentation as of 29 December 2026: check [Submit your plugin](https://claude.com/docs/plugins/submit) if the portal looks different.

What gets submitted is the plugin in [`claude/directory-plugin`](../claude/directory-plugin). The directory no longer takes desktop extensions (`.mcpb`), and a plugin's files must be under 5 MiB each. `ciphey-mcp` is about 16 MB, so people install it themselves first, as the plugin's README says. `ciphey.mcpb` is the install without that step. It is offered on the releases page and in Ciphey's own marketplace, not in the directory.

## Before submitting

The organization that submits probably has to be **Verified** first. Anthropic's pages don't agree on this:

- [Publish and distribute a plugin](https://code.claude.com/docs/en/plugins/publish#submit-to-anthropics-directory) says that the directory refuses a plugin with a local MCP server if the organization isn't Verified. Ciphey's server is one: a command that Claude starts on the user's computer.
- [Publish to the directory](https://claude.com/docs/directory/publish#submit-your-plugin-and-your-mcp-server-as-a-connector) says to put a local server in a plugin bundle, and doesn't mention that condition there.

`claude plugin validate` doesn't check it. **Validate** in the portal does more checks and sends nothing for review, so look at its report first. If it refuses the server, ask for the status: **Help and appeals** on the **Submissions** page, then **Request verified**. That needs a paid plan and a proven domain, and a person at Anthropic decides.

Without the status, Ciphey can still be installed from its own marketplace ([how](mcp.md)). A connector listing would need a server on a public `https://` address, which Ciphey doesn't have.

## In the portal

This needs a paid Claude plan (on Team and Enterprise, an owner).

1. Open <https://claude.ai/directory/manage> and select **Submit new**, then **Plugin bundle**.
2. **Source**: repository `bee-san/Ciphey`, plugin path `claude/directory-plugin` (not `claude/plugin`, which downloads an `.mcpb` and is blocked), and no branch or tag. Connect the GitHub account that owns the repository when asked. Select **Validate**.
3. **Listing details**: these come from `plugin.json` and the README. Compare them with the listing below.
4. **Data handling**: the answers are below.
5. **Compliance**: check the contact email and the four acknowledgements.
6. **Review and submit**: under **How new versions reach the directory**, choose **Scheduled check only** (the other choice needs a webhook in the repository). Turn **Auto-publish passing versions** off: the skill on `master` can name tools that the released `ciphey-mcp` doesn't have yet. Select **Submit for review**.
7. When the version has passed, select **Publish** on the plugin's page. Do the same for later versions, after the Ciphey release they belong to.

A finding marked **Policy hold** doesn't stop the submission: a person at Anthropic looks at it. **MCP server command wasn't read** is a likely one, because the server isn't in the plugin. A finding marked **Blocking** has to be fixed on `master` first, then **Re-validate**. One marked **Will be refused** can be submitted, but the scan then refuses the version.

## Listing

| Field | Value |
| --- | --- |
| Name | Ciphey |
| Identifier | `ciphey` |
| One line | Decode text without knowing how it was encoded: Base64, hex, Morse code, Caesar, Vigenère and many more, also in layers. Runs on your computer. |
| Icon | [`claude/directory-plugin/.claude-plugin/icon.png`](../claude/directory-plugin/.claude-plugin/icon.png) (512 × 512, transparent). The portal may take it only once, when the plugin is first saved or submitted. |
| Documentation | <https://github.com/bee-san/Ciphey/blob/master/docs/mcp.md> |
| Privacy policy | <https://bee-san.github.io/Ciphey/privacy.html> |
| Support | <https://github.com/bee-san/Ciphey/issues> |
| Repository | <https://github.com/bee-san/Ciphey> |
| Licence | MIT |
| Author | bee-san, <https://github.com/bee-san> |

Long description:

> Give Claude a piece of encoded or encrypted text and Ciphey works out what was done to it. It searches through chains of decoders (for example Base64, then hex, then a Caesar shift), breaks classical ciphers without the key, and stops when it finds plaintext.
>
> Every answer lists the decoders that were used, with their keys, and has a picture of the steps. Claude can also run one decoder by name, with or without a key, and ask whether a text is already plaintext.
>
> Ciphey runs on your computer. It makes no network connections and stores nothing.

## Data handling

| Question | Answer |
| --- | --- |
| Does it read or store personal data? | No. It gets only the text that Claude passes to a tool, and stores nothing. |
| Does it send data to other services? | No. It makes no network connections. |
| How long does it keep data? | It doesn't. The text is gone when the call ends. |
| Is it meant for people under 18? | No. |

## Tools

| Tool | Title | `readOnlyHint` | `destructiveHint` | `openWorldHint` | What it does |
| --- | --- | --- | --- | --- | --- |
| `decode` | Decode text | true | false | false | Searches for the plaintext when nobody knows how the text was encoded |
| `decode_with` | Decode with chosen decoders | true | false | false | Runs one or more decoders chosen by name, with a key or without one |
| `detect_plaintext` | Detect plaintext | true | false | false | Says whether a text already is plaintext, and what it is |
| `identify` | Identify a string | true | false | false | Says what a string is, without decoding it: ranked guesses at an encoding, a hash type, a format or a cipher |
| `extract` | Extract encoded parts | true | false | false | Finds the encoded parts of a longer text and decodes each one |
| `guard` | Check a message for hidden content | true | false | false | Decodes what is hidden in a message and flags instructions to an AI, secrets, commands, URLs and IP addresses |
| `explain` | Explain a structured string | true | false | false | Takes a JWT, Chrome origin trial token, URL, UUID, Unix timestamp or IP address apart |
| `encode` | Encode text | true | false | false | The reverse of `decode_with` |
| `verify` | Verify a decoding | true | false | false | Replays a decoding and compares the result with the claimed plaintext |
| `list_decoders` | List decoders | true | false | false | Lists the encodings and ciphers |

There is no sign-in, so there is no test account to give.

## Skill

The plugin has one skill, `ciphey`: a text file that tells Claude when to use the tools and how to read their answers. It runs no commands and asks for no permissions.

## Example prompts

The results are from the released `ciphey-mcp` 0.16.0. `decode` and `decode_with` also return a picture of the steps.

1. **Layers of encodings**

   > I found this in a CTF challenge. What does it say? `G4ZTOOJWMU3TIN3CG44TMZJWMM3TENRVGY3DKZRWMU3TSNZZGVTDMNZXGU3TENLGGZQTMZJWMM2WMNZRGYZDMYJWGE3WI===`

   `decode` returns `flag{layers_all_the_way_down}`, by Base32, hexadecimal and Caesar with key 13.

2. **A cipher without its key**

   > This is a Vigenère cipher, but I lost the key. What does it say? `Ahv nsykpnx iom slee ncpvk tf Uvoizdrz aiiuieh. Plzug kis mznnve duglrj bbx uv nfu hycs aezchv lljf ovfbt kis wyhnxf cz gsae.`

   `decode` or `decode_with` returns the key `HARBOUR` and "The meeting has been moved to Thursday morning. Bring the signed papers and do not tell anyone else about the change of plan."

3. **A cipher with its key**

   > Use Ciphey to decrypt `Xiqh zp ef hup sxr ytkthuzyes` with the Vigenère key LEMON.

   `decode_with` returns "Meet me at the old lighthouse".

4. **A picture of the steps**

   > Use Ciphey to decode this, and show me the steps: `LS4tLiAuLiAuLS0uIC4uLi4gLiAtLi0tIC8gLS4uIC4gLS4tLiAtLS0gLS4uIC4gLi4uIC8gLS0gLS0tIC4tLiAuLi4gLiAvIC0uLS4gLS0tIC0uLiAuIC8gLi0gLi4uIC8gLi0tIC4gLi0uLiAuLS4u`

   `decode` returns "CIPHEY DECODES MORSE CODE AS WELL", by Base64 and Morse code, with [this picture](../images/mcp-decode-graph.png).

5. **What is this text?**

   > Ask Ciphey what `192.168.0.1` is.

   `identify` returns "Internet Protocol (IP) Address Version 4". Claude sometimes calls `detect_plaintext`, which says the same, or `decode`, which returns the text unchanged.

## What was checked

With the released `ciphey-mcp` 0.16.0 and Claude Code 2.1.358, on 29 December 2026:

- `claude plugin validate claude/directory-plugin --strict --profile directory` passes. The portal checks more than that.
- Claude Code loaded the plugin and its skill, connected to `ciphey-mcp` and answered all five examples with its tools.
- `ciphey-mcp` was traced while all ten tools ran: no network connections, and no files opened for writing.
- The repository is 11 MB as an archive and has about 930 files and folders (the portal's limits are 50 MiB and 10,000).
- Not checked: Claude Desktop, Cowork and the portal, which need an account and a Mac or a Windows computer.
