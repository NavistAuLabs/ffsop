# One way to authorise 1Password

`ffsop signin` is the only thing that authorises 1Password access on this Mac. Everything else either
works because of it, or fails at once with a message that names it.

## Before

Every one of these could raise a prompt, and no two looked alike:

| Path | What it raised | What it set up |
|---|---|---|
| `ffsop signin` | the account password, in the terminal | reads only |
| `ffsop connect` | an Inkan window, then 1Password's own dialog | writes only |
| "Connect ffsop…" in Inkan's menu | 1Password's own dialog, with no window before it | writes only |
| `ffsop read`, `ffsop get` | one Inkan window | nothing: a use, not a sign-in |
| `ffsop tool …` | one Inkan window | nothing: a use |
| shuhi `op.desktop://`, ffsop not signed in | fell back to `op`: 1Password's dialog, named for the terminal | nothing |
| shuhi `op.bootstrap://` | looked for a retired local binary, falling back to `op`: 1Password's dialog | nothing |
| `ffsop serve` (launchd) | nothing | holds the 1Password session for writes |

So a Mac could be connected for writes and not signed in for reads, and a read then raised a dialog
that said neither what it was for nor who asked.

## Now

```
ffsop signin
```

1. If ffsop keeps no vault keys it can use (first time, after `ffsop signout`, after a new ad hoc build
   of ffsop): it asks the account password and which vaults, and seals each vault's key with Inkan.
   Otherwise this step is skipped: no password.
2. One Inkan window, one touch. It opens every vault key ffsop keeps together with a one-time key of
   `ffsop serve`. Its rows:
   - each vault: "ffsop may read here: each read asks again, in Inkan". Inkan checks these names
     against the sealed keys, so they are the vaults ffsop really has;
   - "Next: 1Password's own Touch ID dialog: 1Password's rule before ffsop may write to ACCOUNT";
   - "ffsop may write to all of ACCOUNT: until 1Password locks; each write asks again, in Inkan".
3. `serve` signs in to 1Password with its SDK. 1Password shows its own dialog, once. It cannot be
   taken away: the SDK reaches the Private vault only through the desktop app, and the app approves
   each program itself. What ffsop guarantees is that it never comes unannounced: `serve` raises it
   only after the touch on a window that said it would, and for nothing else.

Run again while 1Password is still connected, the window says "No 1Password dialog this time", and
none comes. If 1Password locks while the window is up, signin fails rather than raise a dialog the
window did not announce.

How long it lasts: reads until `ffsop signout` or a new build of ffsop; writes until 1Password locks.
Every read and every write still takes its own Inkan touch, which says what it is: signing in releases
nothing by itself. Writes are not held to the vaults chosen for reading: 1Password approves ffsop for
the account, and each write's own window names its vault.

`ffsop connect` is another name for `ffsop signin`.

## What became of each path

| Path | Now |
|---|---|
| `ffsop signin` | the one command: reads and writes |
| `ffsop connect` | the same command |
| "Connect ffsop…" in Inkan's menu | gone. serve's status line in the menu reads `not connected: run 'ffsop signin'` and offers no action; serve refuses a connect that is not signin's |
| a read with no usable keys | `ffsop is not signed in to 1Password: run 'ffsop signin'`, exit 1, no prompt |
| keys sealed for another build | Inkan refuses before any window; the error says `run 'ffsop signin'`, which seals them again |
| a write while 1Password is not connected | `1Password is not connected: run 'ffsop signin'`, exit 5, no prompt |
| a write with serve not running | says so, and to run `ffsop signin` once launchd has started it |
| serve of an older build than ffsop | `ffsop signin` says to restart serve, with the command |
| shuhi `op.desktop://` | ffsop only. ffsop's own error goes to the caller; `op` is never run |
| shuhi `op.bootstrap://` | ffsop only, unless the caller's shell holds a service account token, which asks nobody |

Without Inkan, `ffsop signin` seals the keys to the Secure Enclave itself and ffsop only reads, with the
system's prompt: `serve`, and so writing, needs Inkan.

## Not covered

`op` is still installed. A program that runs it outside shuhi gets 1Password's dialog as before.
shuhi's builtin `op.desktop://` is `op`; the definition in contrib/ffsop.sh replaces it only where it
is loaded.
