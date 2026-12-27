"""Is a file the code of other people? A library in its own folder counts too, also if the folder is not called "vendor"."""
import functools
import re
from pathlib import Path

from . import advice

PLACE = re.compile(r"(^|/)(?:libs?|library|libraries|plugins?|js|javascripts?|assets|external|contrib)/", re.I)
SIGNS = ("composer.json", "package.json", "bower.json", "license", "license.md", "license.txt", "copying")


@functools.lru_cache(100_000)
def is_library(folder):
    try:
        return any(e.name.lower() in SIGNS for e in Path(folder).iterdir())
    except OSError:
        return False


def of(root, name):
    """The folder of the library, or None for the code of the project."""
    parts = name.split("/")
    for n, part in enumerate(parts[:-1]):
        if part == part.lower() and advice.VENDOR.search(part + "/"):  # src/Vendor is often own code
            more = 2 if part.lower().startswith("vendor") else 2 if n + 1 < len(parts) and parts[n + 1].startswith("@") else 1
            return "/".join(parts[:min(n + 1 + more, len(parts) - 1)])
    for n in range(1, len(parts)):  # the largest folder that looks like a library, below a folder for libraries
        if PLACE.search("/".join(parts[:n - 1]) + "/") and is_library(str(Path(root, *parts[:n]))):
            return "/".join(parts[:n])
    return None
