---
name: Bug report
about: Something is not working in the control panel or node API
title: ''
labels: bug
assignees: ''
---

**Description**

A clear and concise description of the bug.

**Environment**

- nftmc version / commit: (e.g. v0.8.0)
- Role: main panel / managed node
- OS: (Debian 13 "trixie" is the supported target)
- Install method: tarball installer / manual / from source

**Steps to reproduce**

1. 
2. 
3. 

**Expected vs. actual behavior**

What you expected to happen, and what happened instead.

**Logs (sanitized)**

Please remove passwords, tokens and certificate material before pasting:

```
sudo journalctl -u nftmc-api -n 50 --no-pager
sudo ./deploy/verify.sh
```

**Additional context**

Anything else that seems relevant (cluster setup, node count, recent changes).
