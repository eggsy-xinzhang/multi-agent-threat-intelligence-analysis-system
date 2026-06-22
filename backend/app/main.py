"""L0 entry point (micro-step 1): read an indicator, detect its type, print it.

Run:  python -m app.main 185.220.101.47
      python -m app.main example.com
"""

import sys

from .input_layer import detect_and_validate


def main() -> None:
    raw = " ".join(sys.argv[1:]) or input("Enter an indicator: ")
    indicator = detect_and_validate(raw)
    print(indicator.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
