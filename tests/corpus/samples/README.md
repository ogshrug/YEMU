# Calibration samples

These scripts were used to record the traces in `tests/corpus/`. They're harmless. The `mal-*` ones only act like malware: they contact made-up domains, which YEMU's fake internet answers inside the VM, and drop files that do nothing. Their changes are gone when the VM is reverted.

To record a trace again, run `yemu analyze <sample> --vm <vm>`, then `yemu calibrate export <analysis id> --expect <verdict> --name <name>`.
