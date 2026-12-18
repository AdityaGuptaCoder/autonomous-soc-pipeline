# Security and public-release checklist

This repository describes a local academic lab. Treat its secrets and service endpoints as sensitive even when the project is intended for public viewing.

## Before the first public push

- [ ] Rotate the Gemini API key used by the lab. The project handoff specifically flags the active key as having appeared in a local note/screenshot and recommends rotating it before public sharing.
- [ ] Replace the forwarder's `LOCAL_API_KEY` and update the matching Grafana data-source configuration.
- [ ] Replace the NetAlertX API token and update the matching service/Grafana configuration. Check the compose file for the exact variable name; do not guess it.
- [ ] Remove plaintext keys and tokens from local notes, screenshots, terminal scrollback captures, and demo recordings.
- [ ] Confirm that the real `.env` file is ignored and that only `.env.example` is staged.
- [ ] Search the complete repository for API keys, bearer tokens, passwords, private keys, and copied credentials.
- [ ] Review `git status` and the staged file list before committing.
- [ ] Do not upload the project handoff/chat archive. It contains private environment details such as local paths, SSH account naming, and detailed operational notes that are not needed in a public portfolio.
- [ ] Review screenshots manually; secret scanners cannot reliably detect text visible inside images.

## Never commit

- Gemini API keys or other provider credentials
- `LOCAL_API_KEY`, NetAlertX API tokens, passwords, or bearer tokens
- `.env` files, `wazuh-passwords.txt`, private certificates, or private keys
- Runtime `analyses.jsonl`, `state.json`, logs, backups, or raw alert data
- Screenshots showing secrets, personal account identifiers, private IP information, or sensitive endpoint details

## If a secret was committed

Treat it as compromised. Revoke/rotate it immediately. Removing it in a later commit does not remove it from Git history. Do not force-push or rewrite history without first understanding the repository state; for a new repository, the cleanest recovery may be to create a fresh repository history after rotating every exposed secret.

## Safe demo configuration

Use local/NAT-only access for the lab. Do not publish the VM's private credentials or expose the forwarder/NetAlertX APIs to the public internet. AI triage output is advisory and should be reviewed by a human.
