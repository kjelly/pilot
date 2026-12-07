# wazuh-indexer-heap fixtures

Fixtures for the Indexer JVM heap tests (`internal/spec/wazuh_indexer_heap_*_test.go`, Issue #505, spec C13).

## `upstream-single-node-4.14.1.docker-compose.yml`

Sanitized copy of the upstream wazuh-docker v4.14.1 `single-node/docker-compose.yml`; see its header.

## `indexer-jvm-captures-4.14.1.txt`

Real responses of a running wazuh-indexer 4.14.1 (Wazuh single-node stack, official images), taken on a
disposable vm-target guest (Ubuntu 24.04) on 2026-12-06. Each section is one state of the indexer: a line
`== <label>`, then the `_nodes/_local/jvm` response, then the `_nodes/_local/stats/breaker` response.

How it was taken: inside the indexer container, `curl` with the admin client certificate (no password), with
`filter_path` so that only the fields these tests read come back:

- `nodes.*.jvm.mem.heap_init_in_bytes`, `nodes.*.jvm.mem.heap_max_in_bytes`,
  `nodes.*.jvm.using_compressed_ordinary_object_pointers`;
- `nodes.*.breakers.parent.limit_size_in_bytes`, `nodes.*.breakers.parent.tripped`.

The states: `aligned-4096` is `-Xms4g -Xmx4g` (the value of the first real run); for `unaligned-5001` and
`aligned-5008` the heap line of the active Compose file was edited to `-Xms5001m -Xmx5001m` and
`-Xms5008m -Xmx5008m`, only the indexer was recreated (`docker compose up -d wazuh.indexer`), and the capture
was taken once the HTTPS API answered; `restored-4096` is the same indexer after the line was put back.

What they show, and why the gate in `wazuh-manager-apply.yml` requires a multiple of 16: the JVM rounds the
heap up to a multiple of its region size, so an unaligned request runs with a different heap than the one
rendered. A request of 5001 MiB runs as 5247074304 bytes (5004 MiB), 5008 MiB runs as exactly 5251268608
bytes, 4096 MiB as exactly 4294967296 bytes. `heap_init_in_bytes` equals `heap_max_in_bytes` in every state,
and `using_compressed_ordinary_object_pointers` is the string `"true"`, not a boolean. The parent circuit
breaker limit is 0.95 times the heap in every state.

Redaction: the only value replaced is the node id, which is `NODE_ID` here (the guest was disposable and the
id is not a credential; it is replaced to keep the files free of host-specific identifiers). The numbers are
unchanged. Nothing else was in the responses: no credentials, tokens or hashes were requested.
