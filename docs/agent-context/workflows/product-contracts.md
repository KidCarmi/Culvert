# Changing behavior covered by a product contract

Scope: any change to code under a `code` path of an entry in
[contracts/registry.yaml](../../../contracts/registry.yaml). The
[design](../../engineering/PRODUCT-CONTRACTS.md) explains the gate and its limits.

Find the entries you touch:

```
go run ./cmd/contractcheck impact -base origin/main
```

Before modifying the behavior:

1. **Name the affected contract IDs.** Critical behavior with no entry is not
   exempt. Say so and propose an entry; do not assume it is free to change.
2. **State whether customer-observable behavior changes**, in one sentence an
   operator would understand.
3. **Name the authority that owns the behavior** (the entry's `authority`). Do
   not infer ownership from names, defaults or what the code happens to do.
4. **Assess deployed state:** upgrade, downgrade, backup/restore and recovery.
   On-disk and wire formats already exist on customer machines.
5. **Add or update executable contract tests** beside the owner. Never delete,
   skip or loosen a registered test, and never edit the registry so that an
   implementation passes.
6. **Record an intentional contract change.** Add an `amended` or `retired`
   record with a specific reason in the same change. The gate is automated: the
   record lets the change pass and is listed in the job summary, so write the
   reason for a reader who was not there. Do not set `owner_approved`; that flag
   records the owner confirming an invariant's wording.

`open` entries are undecided questions, not rules: report the question, do not
resolve it by implementation. Passing tests, lint and scanners do not show that
a contract is intact.

Checks for a change to the registry or its tooling:

```
go test -race ./internal/contracts/...
go run ./cmd/contractcheck validate
```

## Management surfaces (ADR-0066)

A change that adds or moves a setting, env var, flag, config-file key, mux
route, product binary, external module or GUI binding is a management surface.
Every one the checker discovers must be claimed in
[contracts/management-surface.yaml](../../../contracts/management-surface.yaml):

```
go run ./cmd/contractcheck surface -base origin/main
```

The gate is **report-only** until the owner activates it; treat its problems as
findings to fix anyway. Classify a new declaration into a capability with the
class its behavior deserves; never add it to an `unclassified` baseline entry
or grow `debt`. Entering a low-requirement class or adding an exemption needs
the owner's signature: do not sign, and never edit
`contracts/approvals/allowed_signers`. Design and classes:
[MANAGEMENT-SURFACE-CONTRACT.md](../../engineering/MANAGEMENT-SURFACE-CONTRACT.md).
Current status, blockers and owner-only actions (read before continuing ADR-0066
work, and update it in the same change):
[MANAGEMENT-SURFACE-CONTRACT-STATUS.md](../../engineering/MANAGEMENT-SURFACE-CONTRACT-STATUS.md).
