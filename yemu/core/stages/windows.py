"""Windows runs: Defender on or off for the run."""

from yemu.core.stages.common import Stage
from yemu.core.vm_backend import GuestCommandError


class Windows(Stage):
    def _defender_wanted(self):
        a = self.config["analysis"]
        return bool(a["windows_defender"]), bool(a["windows_defender_scan"])

    async def _set_defender(self, run, realtime, scan):
        self._notify_ui(
            f"Setting up Defender: real-time protection {'on' if realtime else 'off'}, "
            f"{'scanning the sample' if scan else 'drives excluded from scanning'}..."
        )
        try:
            state = await run.windows.set_defender(realtime, scan)
        except GuestCommandError as e:
            self._notify_ui(f"Could not change Defender's settings: {e}", "WARN")
            return
        if state.get("service") != "True":
            self._notify_ui("Defender's service did not start in the guest; it is not protecting this run.", "WARN")
        elif state.get("realtime") != str(bool(realtime)):
            self._notify_ui(
                f"Defender's real-time protection stays {'on' if state.get('realtime') == 'True' else 'off'}: "
                + ("Tamper Protection is on in the guest; turn it off in Windows Security and take the snapshot "
                   "again to change it." if state.get("tamper") == "True" else "Windows refused the change."),
                "WARN",
            )  # fmt: skip
