# ClamAV signature snapshot

ClamAV 1.5.4 was used with the `main`, `daily` and `bytecode` databases.
Signature databases change daily, so the exact snapshot must be archived:

```bash
freshclam --datadir=/opt/clamav-db           # once, at freeze time
sigtool --info /opt/clamav-db/main.cvd   > configs/clamav/DB.lock
sigtool --info /opt/clamav-db/daily.cvd  >> configs/clamav/DB.lock   # or daily.cld
sigtool --info /opt/clamav-db/bytecode.cvd >> configs/clamav/DB.lock
sha256sum /opt/clamav-db/*.c?d >> configs/clamav/DB.lock
tar czf clamav-db-snapshot.tgz -C /opt/clamav-db .   # deposit with the data (Zenodo/IEEE DataPort)
```

At reproduction time, point the engine script at the archived snapshot:
`CLAMAV_DB=/opt/clamav-db bash experiments/12_run_engines.sh <COHORT>`.
