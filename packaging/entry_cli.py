import sys

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--yemu-isolated-worker":
        # a locked-down parser process (yemu/core/isolate.py); kept off the CLI's own argument parser
        from yemu.core.isolate import worker_main

        sys.exit(worker_main(sys.argv[2:]))
    from yemu.cli import main

    sys.exit(main())
