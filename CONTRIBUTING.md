# Contributing

## Build and test

```sh
cmake -S . -B build -DNFTPP_BUILD_TESTS=ON -DNFTPP_BUILD_EXAMPLES=ON
cmake --build build
ctest --test-dir build
```

Tests need GoogleTest (installed, or downloaded by CMake). The kernel and nft-comparison
tests also need unprivileged user namespaces and `nft`; without them they are skipped, not
failed.

| Test program | Checks |
|---|---|
| `rule_expr_test` | every `Rule` method generates the same expressions as nft |
| `input_test` | bad input throws `std::invalid_argument`, good input doesn't |
| `kernel_test` | `Batch` against the real kernel, in a private network namespace |
| `compile_fail.*` | type mistakes don't compile |

## Adding a Rule method

1. **Compare with nft first.** Find the nft syntax for what the method does, and look at the
   expressions nft generates:

   ```sh
   unshare -rn sh -c 'nft add table inet t; nft add chain inet t c;
                      nft --debug=netlink add rule inet t c tcp dport 22 accept'
   ```

   Build the same expressions. A value set with the wrong size (`set_u32` on a 1-byte or
   8-byte attribute) is silently ignored by libnftnl, and the result compiles and looks
   right. Comparing with nft is how such bugs are found.

2. **Add a case to `tests/rule_cases.hpp`**: the nft rule, the nftpp code, and nft's
   expressions. `rule_expr_test` then checks nftpp against them, the oracle test checks them
   against the nft on your machine, and `kernel_test` checks the kernel accepts the rule.
   Leave `expected` empty at first: the oracle test's failure message shows what nft
   generates. If nftpp should deliberately differ, set `differs_from_nft` and say why.

3. **Add bad inputs to `tests/input_test.cpp`** if the method validates anything.

4. **Document it** with `///` comments, including `@throws`. The documentation build warns
   about anything public without one:

   ```sh
   cmake --build build --target docs
   ```

## Style

- Readable code first: a rule should read like the nft rule it replaces.
- Named types instead of kernel constants in the public headers. Kernel values are checked in
  `src/kernel_values.cpp`.
- Bad input throws while the rule is built, not when it is committed.
