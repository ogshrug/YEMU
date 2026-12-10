# Calibration samples

Harmless scripts used to record the real traces in `tests/corpus/`. The `mal-*` ones only *imitate* malware: they
contact made-up domains (answered by YEMU's fake internet inside the isolated VM), drop inert files and change things
inside the throwaway analysis VM. None of them carries a real payload.

To re-record a trace: `yemu analyze <sample> --vm <vm>`, then
`yemu calibrate export <analysis id> --expect <verdict> --name <name>`.
