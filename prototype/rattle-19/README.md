# Prototype: a finished store completes

**Throwaway.** This branch answers one question for Rattle, [zeroae/rattle#19](https://github.com/zeroae/rattle/issues/19): which clause makes `AArch64User.Machine.Properties.Closed-Fair` say that a finished store is seen? It is not meant to be merged. The write-up is `docs/research/0001-019-store-visibility-clause.md` in `zeroae/rattle`.

The clause is `Closed-Fair.completes`, in `aarch64-user/AArch64User/Machine/Properties.antt`.

```
./run.sh                                          # this folder
./run.sh --with-blocker-b 0001-018-sync-views.patch   # with Rattle's Blocker B change as well
```

## To keep

- `Thread-loads` and `Closed-Fair.completes` in `Machine/Properties.antt`, once the owner has settled the wording.
- `Proofs/Visible.antt`, and the changes to `Proofs/Fair.antt` and `Proofs/Subset.antt`: `FairRunExists` and `SubsetSuffices` with the clause.
- From this folder, `blocked_owes`, `load_exact`, `rmw_exact` and `settled` in `src/Clause.antt`. They say what the clause means.
- `src/Order.antt` belongs in Rattle, for step 1 of its ADR-0001-005.

The rest is scaffolding. `Setup.antt` and `Sound.antt` come from Rattle's `docs/research/0001-014-counterexamples`, and a thread's loads can now be told which time to read from.

## What is here

| File | Shows |
|---|---|
| `src/BlockerA.antt` | The run of Blocker A has every clause that `Closed-Fair` had before (`fair_before`) and isn't fair any more (`notFair`). |
| `src/Never.antt` | A thread that loads the old value once, and never loads the address again, stays fair (`fair`). By the "views move on" wording it wouldn't (`notFloor`). |
| `src/While.antt` | A thread that loads the old value three times after the store has finished, and then the new one, stays fair (`fair`, `gets`). |
| `src/Clause.antt` | A blocked or ended thread owes nothing (`blocked_owes`). `coh` tells exactly what a load or an atomic got (`load_exact`, `rmw_exact`). In a fair run one bound does for all stores made by time `t` (`settled`). |
| `src/Order.antt` | With such a bound, no cycle and finitely many threads, an infinite run can be put in an order that leaves no step out (`linear`). A rank, such as the time in the log, replaces the last two conditions (`linearByRank`). Without a bound it can't (`bound_needed`, `no_order`). |
| `with-blocker-b.patch` | What changes here when Blocker B's patch is applied first: two lines in a proof, three patterns, and one move of the schedules. |
