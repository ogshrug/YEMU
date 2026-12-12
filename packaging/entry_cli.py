import sys

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--yemu-isolated-worker":
        # a locked-down parser process (yemu/core/isolate.py); kept off the CLI's own argument parser
        from yemu.core.isolate import worker_main

        sys.exit(worker_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "--yemu-volatility":
        # the bundled Volatility 3, started by yemu/core/memory_forensics.py inside the locked-down launcher
        from volatility3.cli import main as volatility

        sys.argv = ["vol", *sys.argv[2:]]
        sys.exit(volatility())
    from yemu.cli import main

    sys.exit(main())
