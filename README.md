# Cable smart accounts

This repository contains Cable's post-quantum smart-account research prototype. It uses OpenZeppelin's ERC-4337 account foundation and pinned Quip ERC-7913 verifiers. The local demo funds an undeployed account, spends on its first UserOperation, receives a second deposit and exercises independent key recovery.

See the [prototype README](packages/smart-accounts/README.md) for reproduction and the [benchmark results](packages/smart-accounts/docs/benchmarks.md) for the limits of the selected profile.
