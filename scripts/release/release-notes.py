"""Extract the matching version section from the tracked changelog."""

import pathlib
import re
import sys


def release_notes(changelog, tag):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", tag):
        raise ValueError("expected a version tag such as v0.1.4")
    version = tag[1:]
    sections = re.split(r"(?m)^## ", changelog)
    matches = [section for section in sections[1:]
               if section.split(None, 1)[0:1] == [version]]
    if len(matches) != 1:
        raise ValueError(f"expected one changelog section for {version}")
    return "## " + matches[0].strip() + "\n"


if __name__ == "__main__":
    try:
        notes = release_notes(pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8"), sys.argv[1])
    except (IndexError, ValueError) as error:
        sys.exit(str(error))
    sys.stdout.write(notes)
