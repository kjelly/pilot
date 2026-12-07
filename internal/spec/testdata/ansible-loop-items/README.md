# ansible-loop-items

Real JSON-callback captures of looped tasks, one pair per ansible-core series, that
`internal/spec/restic_callback_loop_items_test.go` reads through `callbackLoopItem`
(`restic_apply_testlib_test.go`).

| File | Playbook shape | Shows |
|---|---|---|
| `assert-loop-mixed-ansible-{2.19.15,2.22.1}.json` | `assert` over two items, the second fails | 2.19 prints `failed` on each item; 2.22 prints only `exception` on the failed one |
| `assert-loop-pass-ansible-{2.19.15,2.22.1}.json` | the same loop, every item passes | no item message is added to the task's own |
| `debug-loop-skipped-ansible-{2.19.2,2.22.1}.json` | `debug` over `[keep, drop]` with `when: item == 'keep'` | 2.19 prints `skipped: true` on `drop`; 2.22 prints only `skip_reason` and `false_condition` |

The values are made up (`/work/...` paths, zeroed ids, fixed timestamps); the key sets are as
Ansible printed them. They contain no secrets and no host-specific values.
