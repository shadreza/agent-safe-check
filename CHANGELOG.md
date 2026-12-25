# Changes

## 0.9.1, 2026-12-25

- Repaired: a random key that ends like a number, such as `0x7`, was missed in an address or a header. In a test with fake keys, this was about 1 in 13,000.

## 0.9.0, 2026-12-25

The first version in its own repository. It is a pilot version.

- `report`: one answer, and resolutions for each group of problems. Also a table for a spreadsheet.
- `clean-copy`: a copy for an AI agent, without history and without found secrets.
- A reader that understands the context of a secret, also in Japanese.
- Masks for long keys. Passwords are always hidden.
- `decide` can close many findings with one command.
- Search for hidden characters and dangerous orders to AI tools.
- `install.sh` for Linux and macOS, and `doctor` to examine the setup.
- Checks for GitHub and GitLab.
- A test makes sure that no text pattern can run for hours.

**Not tested yet:** macOS, ARM, and Windows with WSL2.
