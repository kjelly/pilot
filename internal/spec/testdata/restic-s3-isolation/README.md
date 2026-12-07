Real capture of `restic -r s3:http://127.0.0.1:18333/bkt/host-b snapshots --retry-lock 5s`
(restic 0.18.0) run with the access key of an S3 identity limited to
`List|Read|Write:bkt/host-a/*` on a throwaway `chrislusf/seaweedfs:4.37`
(`server -dir=/data -s3 -s3.config=...`). The command exits 1, prints nothing on
stdout and the three lines below on stderr: the neighbouring prefix is refused
by the S3 server, not "repository does not exist". The same text comes back for
a path that does not exist at all next to the identity's own prefix
(`bkt/host-a-isolation-probe`), which is what spec row C13 of restic-backup.md
relies on. The identity's own prefix answered the same command with exit 0.
No credential appears in the capture.
