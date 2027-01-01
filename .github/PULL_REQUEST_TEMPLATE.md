## Summary
<!-- What changed and why? -->

## Checklist
- [ ] Preserves privilege separation (web server never reads root-only secrets or binds `0.0.0.0`)
- [ ] No heavy new dependencies added unnecessarily
- [ ] Python & Bash syntax checks pass
- [ ] Tested locally with `--demo` mode (if UI/API changed)
- [ ] `bash scripts/privacy-audit.sh` passes with **zero** personal IPs/domains/secrets
