"""The former SSH launcher is retired in the local-only edition."""


def main():
    raise SystemExit(
        "Remote execution is disabled. Run python main.py on this computer "
        "and enter 'scan demo baseline' for the built-in loopback exercise."
    )


if __name__ == "__main__":
    main()
