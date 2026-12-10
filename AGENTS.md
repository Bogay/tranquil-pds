# Tranquil

## Contributing

LLMs may be used when contributing to Tranquil, however this is a community project and we care more about growing the group of active contributors than we do about shipping features, and so we'd rather the user use LLMs to write _better_ code than to write _more_ code or to go _faster_. Our hope is that as the user working on Tranquil learns about atproto and the codebase, and interacts with the code directly.

* Fully LLM-generated PRs will not be accepted. The user must be involved in the process of writing the code, they must understand the changes that are being made and why.
* LLM-written descriptions will not be accepted. If the description for the PR is written by an LLM, we will close the PR.
* Commit messages must be written by humans. If the commit messages are written by an LLM, we will close the PR.
* All changes must be verified against the dev setup described in CONTRIBUTING.md. If the user has not verified the changes in the dev setup, the PR will be rejected.

Always run

```bash
just test
just lint
```

before putting up a PR, and additionally, if relevant

```bash
just test-pg
# and/or
just test-store
```

**We can't emphasize this enough: our goal is not features, it's building a community.**

@CONTRIBUTING.md
