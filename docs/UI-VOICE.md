# UI voice - one word for one thing (spec 046 D3)

Every screen uses these words. When a new screen needs a term that is not here, add it here first, then use it. A
sentence in the UI must not contradict the coverage card or the admin guide.

## The things

| Thing | The word | Never |
|---|---|---|
| The prompt-injection layer Goose Web switches on for every Goose | **Prompt Guard** (capital P, capital G); "for all of Goose" only when saying what it covers | "prompt guard", "the guard" in a heading, "PI detection", "security mode" |
| Goose's own feature (pattern detection inside the agent) | **Goose's own prompt-injection detection** | "native guard", "Goose security" |
| The reviewer model that judges tool calls | **adversary review** (never "adversary mode" in a button) | "adversary", "reviewer mode" |
| Goose's JavaScript tool runner | **Code Mode** (always with `execute_javascript` in parentheses the first time on a page) | "code execution", "JS mode" |
| The loopback service that serves sandboxed members their models | **model gateway** | "the proxy", "model proxy", "LLM proxy" |
| One upstream behind the model gateway | **route** (id, then models) | "provider" (that word is Goose's own provider list), "endpoint" |
| A user who is not an administrator | **member** | "user" in prose about isolation, "guest", "tenant" |
| An isolated member's container | **sandbox** | "jail", "container" alone |
| A model vendor's API credential | **credential** (with its id, never its value) | "API key", "token" (a token is Goose Web's own member token) |
| The update of Goose Web itself | **Goose Web** + version | "the UI", "the front end", "the gateway" when the product is meant |
| The update of the agent binary | **Goose** + version (`goose.exe` when the file matters) | "the CLI", "goose serve" |
| Admin > Settings > Updates | **Updates** | "update page", "upgrade" in the noun |
| Starting an update without waiting for idle | **force** ("Force it: do not wait for Goose Web to be idle") | "skip wait", "override", "kill chats" |
| What the guard enforces, as a whole | **guarded** / **NOT guarded** / **off** (the coverage verdict, in those exact words) | "secure", "protected", "partially guarded" |

## The rules

1. **State the consequence, once, on the page.** "Turn ON Prompt Guard for all of Goose" says what it writes and
   where; a running update says which chats it interrupts. A confirm dialog repeats it, it does not introduce it.
2. **Numbers carry their unit and their source.** "12 h" not "12"; "checked 2026-12-14 10:17" not "recently".
3. **A version is `1.30.0`, a tag is `v1.30.0`, a commit is 7 characters.** Never mix them in one sentence.
4. **Buttons are verbs in the imperative**, sentence case: "Check for updates", "Update to 1.30.0", "Switch Code
   Mode off for all of Goose". Not "Submit", not "OK".
5. **Empty and error states say what to do next**, in one sentence, and name the page or command that does it.
6. **Never call a gap acceptable.** If something is not covered, the verdict says `NOT guarded` and the page says
   what closes it - or says plainly that nothing on the page does.
