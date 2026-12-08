# Contributing to ffsop

`ffsop` is an intentional, hardened divergent fork of Jeremy Schlatter's [`opcli`](https://github.com/jeremyschlatter/opcli), published under **NavistAuLabs** for experimental/local-database 1Password workflows wired to [inkan](https://github.com/NavistAu/inkan) and [shuhi](https://github.com/NavistAu/shuhi).

## Before you submit

1. **Test locally:**
   ```sh
   make test
   ```
2. **Keep test schemas minimal:** Do not commit extracted proprietary SQL migrations or binary dumps from the 1Password desktop application.

## Code of Conduct

All participants are expected to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report conduct issues to **foss+conduct@navist.com.au**.
