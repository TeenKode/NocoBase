"""Configure bundled V2 plugins through the official pm CLI, on fresh installs only."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PREFIX = "@nocobase/plugin-"
BEGIN = "--- BEGIN_PLUGIN_LIST_JSON ---"
END = "--- END_PLUGIN_LIST_JSON ---"

def load_profile(path=HERE / "plugin-profile.json"):
    profile = json.loads(path.read_text())
    version = (HERE / "PLATFORM_VERSION").read_text().strip()
    if profile["platformVersion"] != version:
        raise ValueError("Plugin profile version mismatch")
    required = [name for group in profile["groups"].values() for name in group]
    disabled = profile["disabled"]
    for names in (required, disabled):
        if len(set(names)) != len(names) or any(not re.fullmatch(r"[a-z0-9][a-z0-9-]*", n) for n in names):
            raise ValueError("Invalid or duplicate plugin name")
    if set(required) & set(disabled):
        raise ValueError("Conflicting plugin profile")
    return version, [PREFIX + n for n in required], [PREFIX + n for n in disabled]

def parse_list(output):
    if output.count(BEGIN) != 1 or output.count(END) != 1:
        raise ValueError("Native pm list returned no unambiguous JSON")
    raw = output.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    result = {}
    for item in json.loads(raw):
        name = item["packageName"]
        if type(item["enabled"]) is not bool or name in result:
            raise ValueError("Invalid native plugin inventory")
        result[name] = item["enabled"]
    return result

def cli(app, *args):
    # Do not log CLI output: even initialization errors can contain config.
    result = subprocess.run(["yarn", "nocobase", "pm", *args], cwd=app,
                            capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError("Native pm " + args[0] + " failed")
    return result.stdout

def plan(inventory, required, disabled):
    missing = sorted(set(required) - inventory.keys())
    if missing:
        raise ValueError("Required plugins absent: " + ", ".join(missing))
    return ([n for n in required if not inventory[n]],
            [n for n in disabled if inventory.get(n) is True])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--fresh-install", action="store_true",
                        help="Apply profile only during initialization, before serving users")
    args = parser.parse_args()
    version, required, disabled = load_profile()
    app = args.app.resolve(strict=True)
    for name in required:
        manifest = json.loads((app / "node_modules" / name / "package.json").read_text())
        if manifest["name"] != name or manifest["version"] != version:
            raise ValueError("Plugin identity/version mismatch: " + name)
        if manifest.get("nocobase", {}).get("editionLevel", 0) != 0:
            raise ValueError("Required plugin is not Community: " + name)
    inventory = parse_list(cli(app, "list"))
    enable, disable = plan(inventory, required, disabled)
    if args.fresh_install:
        if enable:
            print("Enabling native plugins:", ", ".join(enable), flush=True)
            cli(app, "enable", *enable)
        # Re-read after dependency resolution before disabling unwanted features.
        inventory = parse_list(cli(app, "list"))
        _, disable = plan(inventory, required, disabled)
        if disable:
            print("Disabling external/public capabilities:", ", ".join(disable), flush=True)
            cli(app, "disable", *disable)
    inventory = parse_list(cli(app, "list"))
    enable, disable = plan(inventory, required, disabled)
    if enable or disable:
        raise ValueError("Plugin state mismatch: missing active=" + ", ".join(enable)
                         + "; unexpectedly active=" + ", ".join(disable))
    # Print only plugin names and counts, not arbitrary package descriptions.
    print(f"Native plugin profile verified: {len(required)} required; {len(disabled)} excluded")

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
