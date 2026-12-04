Real capture of `echo 's3.bucket.list' | weed shell` run inside a throwaway
`chrislusf/seaweedfs:4.37` container (`server -dir=/data -s3`) after creating the
buckets `abc`, `host.with.dots` and `pilot-restic-backup` with
`s3.bucket.create`. stdout only; stderr was empty and the exit code 0. Each line
is two spaces, the bucket name, then a tab-separated `size:` and `chunk:`
field. A bucket name of fewer than three characters (`a`) was not created and is
not listed. No credentials are involved.
