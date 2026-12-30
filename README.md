# ffsop

**Fast Find Secrets in OP** — a read-only, hardened macOS 1Password CLI that decrypts 1Password's local SQLite cache directly (~30× faster than `op`) and routes Touch ID prompts through **[inkan](https://github.com/NavistAu/inkan)**. *(Officially "Fast Find Secrets in OP" — unofficially "for fuck's sake, `op`", born out of waiting on 1Password's official CLI.)*

> **NavistAuLabs experimental fork:** `ffsop` is an intentional, hardened fork of Jeremy Schlatter's [opcli](https://github.com/jeremyschlatter/opcli). We forked it after upstream politely declined [PR #9](https://github.com/jeremyschlatter/opcli/pull/9) (Secure Enclave vault-key sealing and `inkan` integration) as out of scope for `opcli`, with encouragement to maintain a separate fork.

## Why `ffsop` exists (and why `op` CLI isn't enough on its own)

1Password's official `op` CLI is **painfully slow** in interactive and agentic workflows — every single `op read` pays a heavy IPC/cold-start penalty against the desktop app, which turns multi-secret command runs (like **[shuhi](https://github.com/NavistAu/shuhi)** injecting a set of 5–10 variables before running a task) into seconds of dead wait and generic `Allow tmux to get CLI access` prompts.

`ffsop` solves the read path by combining two ideas:
- **~30× faster local reads (from `opcli`):** No network round-trips and no desktop-app IPC — it reads directly from 1Password's local SQLite database.
- **Hardened per-vault Secure Enclave keys (why we forked):** `opcli` stores your account password in a Keychain item readable by any binary signed with its release key, checks Touch ID in-process, and caches approvals in a file. `ffsop` keeps **no account password and no account-wide key** — sign-in seals only the keys of the vaults you explicitly choose to individual Secure Enclave keys, and hands Touch ID to **[inkan](https://github.com/NavistAu/inkan)** so you see *which* agent asked, *which* vault and item, and *why*.

For official-SDK reads, writes, and batched `shuhi commit` transactions, use **[`inkan-op`](https://github.com/NavistAu/inkan#official-1password-sdk-adapter-adaptersop--inkan-op)** (shipped in `inkan`), which automatically fast-paths `read` and `get` through `ffsop` whenever `ffsop` is installed on `PATH`.

![opcli ran 31.42 ± 2.44 times faster than op](benchmark-1c672f99056.png)

## Build

```bash
make         # ./ffsop, ad hoc signed
make signed  # ./ffsop, signed with a Secure Enclave key: asks for Touch ID
make test    # with a fake Inkan: no Touch ID
make install # make signed, then installs ffsop to ~/.local/bin
```

Needs Xcode Command Line Tools and Go. **[Inkan](https://github.com/NavistAu/inkan)** in `~/Applications/Inkan.app` is optional: sign-in uses it if it is there.

## Use

```bash
ffsop signin                                    # seals chosen vault keys; forgets account password
ffsop read "op://Private/Item/field"            # also op://Private/Item/Section/field
ffsop read "op://work:Vault/Item/field"         # account prefix; or --account, or OP_ACCOUNT
ffsop get "op://Private/Item"                   # item JSON, concealed values masked
ffsop get --reveal "op://Private/Item"
ffsop get --reveal "op://Private/A" "op://Private/B"   # one prompt, each item's JSON in turn
ffsop list                                      # the vaults ffsop was given; no prompt
ffsop account list
ffsop signout                                   # deletes the sealed keys; no prompt
```

`OPCLI_AUTO_ACCOUNT=1` looks for a vault in every signed-in account when the ref names no account.

`read` and `get` ask for Touch ID once. Without **[inkan](https://github.com/NavistAu/inkan)** that is the default macOS prompt, which names the vaults and nothing else. With `inkan`, you get the full process tree, bound vaults, and items. Callers such as **[shuhi](https://github.com/NavistAu/shuhi)** pass `--for <program>` (`FFSOP_FOR`) and `FFSOP_REASON` so `inkan` displays who the secret is for and why the agent asked. Nothing stays approved. When nobody approves (denied, no biometry, locked screen) `ffsop` exits **3**; any other error exits **1**.

### Signing in

`ffsop signin` asks for your account password and which vaults `ffsop` may read, seals each chosen vault's key with Inkan (or the Secure Enclave directly if Inkan isn't installed), and forgets the account password and account-wide key immediately. Reads work until `ffsop signout`.

The password is asked again after `ffsop signout` (which is how to change the vaults `ffsop` has), after 1Password changes a vault's key, after your fingerprints change, after installing or removing Inkan, and after a new build of `ffsop` unless signed (`make signed`).

## Security

`~/.ffsop` holds three files, each `0600`:

- `credentials.json`: the signed-in accounts (email, sign-in URL), no secrets
- `vaults.json`: for each vault, its names and its key, sealed by Inkan, or by ffsop without it
- `item-ids.json`: for each item title ffsop has read, the UUID of the one item with it, so the next read decrypts that item's overview, not every one in the vault. Titles, no values; an entry is used only if the item's title still matches, and a title several items share is not recorded

| | |
|---|---|
| Account password, account-wide key | not stored; in memory only during `ffsop signin` |
| A touch releases | the keys of the vaults that command reads |
| Vault in the window | the one sealed with the key, checked by Inkan |
| Item in the window | ffsop's word: 1Password encrypts a vault's items with one key |
| Another program asking Inkan for a key | refused, with no window: the key is sealed for this build of ffsop |

The last three rows are with Inkan. Without it the vault in the prompt is still the one sealed with the key, but nothing says who asks, and any program running as you can use the stored key with a prompt of its own. A key Inkan sealed is never opened without Inkan.

Not stopped: a program running as you can run `ffsop` and hope you approve, read what `ffsop` prints, or replace `ffsop` or `inkan`. One that can write to 1Password's database could put another item of the same vault under the title you see. `ffsop` takes neither the database's place nor `inkan`'s from its environment. Without your finger none of these reads anything.

## Part of the Navist Secrets Ecosystem

- **[inkan](https://github.com/NavistAu/inkan)** — purpose-built macOS Touch ID approval UI and `inkan-op` official SDK adapter (which uses `ffsop` for fast local reads).
- **[shuhi](https://github.com/NavistAu/shuhi)** — least-privilege secret injector, trust review TUI, and leak auditor for agents.
- **[daihitsu](https://github.com/NavistAuLabs/daihitsu)** — USB HID hardware keyboard dongle (`hitsu`) for typing into isolated consoles (Proxmox, PiKVM, BIOS).
- **[ironbark](https://github.com/NavistAu/ironbark)** — OpenBao-backed secrets & policy infrastructure, paired with **[openbao-plugin-secrets-onepassword](https://github.com/NavistAu/openbao-plugin-secrets-onepassword)** and **[openbao-plugin-secrets-voidstar](https://github.com/NavistAu/openbao-plugin-secrets-voidstar)**.

## Licence

MIT, as opcli. Copyright Jeremy Schlatter and Navist contributors; see [LICENSE](LICENSE).

---

*Built by **[Navist](https://navist.com.au)** — for more information and the full architecture story, see **[Setec Astronomy](https://navist.com.au/case-studies/setec-astronomy)**.*
