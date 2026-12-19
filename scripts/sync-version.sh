#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION_FILE="${ROOT_DIR}/VERSION"
SCOPE="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scope)
      if [[ $# -lt 2 ]]; then
        echo "Missing value for --scope (expected comma-separated: all,server,kbox,windows,ios,android)" >&2
        exit 1
      fi
      SCOPE="$2"
      shift 2
      ;;
    --scope=*)
      SCOPE="${1#--scope=}"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/sync-version.sh [--scope <csv>]

Scopes (comma-separated, default: all):
  all       Sync all platforms (server, kbox, windows, ios, android)
  server    Sync kestrel-server, TUI, panel.html, install.sh
  kbox      Sync cmd/0ghost and internal/client
  windows   Sync desktop-max Cargo.toml/Cargo.lock and internal/client
  ios       Sync mobile/mobile.go, internal/client, and ios/vpn/*.plist
  android   Sync mobile/mobile.go, internal/client, and android/app/build.gradle.kts

Always updates README.md top-line version heading to match VERSION.
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! -f "${VERSION_FILE}" ]]; then
  echo "VERSION file not found: ${VERSION_FILE}" >&2
  exit 1
fi

RAW_VER="$(tr -d ' \t\r\n' < "${VERSION_FILE}")"
VER="${RAW_VER#v}"
VER="${VER%-LTS}"
if [[ ! "${VER}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "Invalid VERSION '${RAW_VER}' (expected X.Y.Z, e.g. 4.2.31)" >&2
  exit 1
fi

BUILD_NUM="$((BASH_REMATCH[1] * 100 + BASH_REMATCH[2] * 10 + BASH_REMATCH[3]))"
TAG_VER="v${VER}"

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "Python interpreter not found" >&2
  exit 1
fi

"${PYTHON_BIN}" - "${ROOT_DIR}" "${VER}" "${BUILD_NUM}" "${TAG_VER}" "${SCOPE}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
ver = sys.argv[2]
build_num = sys.argv[3]
tag_ver = sys.argv[4]
raw_scope = sys.argv[5].strip().lower()

valid_scopes = {"all", "server", "kbox", "windows", "ios", "android"}
requested = {s.strip() for s in raw_scope.split(",") if s.strip()}
if not requested or not requested.issubset(valid_scopes):
    raise SystemExit(f"Invalid --scope '{raw_scope}'. Allowed: {sorted(valid_scopes)}")

if "all" in requested:
    scopes = {"server", "kbox", "windows", "ios", "android"}
else:
    scopes = requested

updated = []

def write_lf(p: pathlib.Path, content: str):
    p.write_text(content, encoding="utf-8", newline="\n")
    updated.append(p.relative_to(root).as_posix())

def sub_once(rel: str, pat: str, repl: str):
    p = root / rel
    text = p.read_text(encoding="utf-8")
    new_text, count = re.subn(pat, repl, text, count=1)
    if count != 1:
        raise RuntimeError(f"failed to update version in {rel}")
    write_lf(p, new_text)

# Always sync top-level release heading in README.md
sub_once("README.md", r"(?m)^# Kestrel \(`v[0-9]+\.[0-9]+\.[0-9]+`\)", f"# Kestrel (`{tag_ver}`)")

if "server" in scopes:
    sub_once("internal/server/server.go", r'(var\s+Version\s*=\s*")[^"]*(")', rf'\g<1>{tag_ver}\2')
    sub_once("internal/tui/upgrade.go", r'(var\s+CurrentVersion\s*=\s*")[^"]*(")', rf'\g<1>{tag_ver}\2')
    p_upg = root / "internal/tui/upgrade.go"
    utext = p_upg.read_text(encoding="utf-8")
    utext, uc = re.subn(
        r"(Description=Kestrel-RTC \(KRTC\) )v[0-9]+\.[0-9]+\.[0-9]+( Dual-Stack Server)",
        rf"\g<1>{tag_ver}\2",
        utext,
        count=1,
    )
    if uc != 1:
        raise RuntimeError("failed to update systemd Description in internal/tui/upgrade.go")
    p_upg.write_text(utext, encoding="utf-8", newline="\n")

    sub_once(
        "internal/server/web/panel.html",
        r'(<span id="panel-version"[^>]*>)v[0-9]+\.[0-9]+\.[0-9]+(</span>)',
        rf'\g<1>{tag_ver}\2',
    )

    p_inst = root / "install.sh"
    itext = p_inst.read_text(encoding="utf-8")
    itext, ic = re.subn(r"v[0-9]+\.[0-9]+\.[0-9]+", tag_ver, itext)
    if ic < 1:
        raise RuntimeError("failed to update version strings in install.sh")
    write_lf(p_inst, itext)

if "kbox" in scopes:
    sub_once("cmd/0ghost/main.go", r'(var\s+gatewayVersion\s*=\s*")[^"]*(")', rf'\g<1>{tag_ver}\2')

if scopes & {"kbox", "windows", "ios", "android"}:
    sub_once("internal/client/engine.go", r'(var\s+Version\s*=\s*")[^"]*(")', rf'\g<1>{tag_ver}\2')

if scopes & {"ios", "android"}:
    sub_once("mobile/mobile.go", r'(var\s+Version\s*=\s*")[^"]*(")', rf'\g<1>{tag_ver}\2')

if "windows" in scopes:
    for rel, pkg in (
        ("desktop-max/Cargo.toml", None),
        ("desktop-max-installer/Cargo.toml", None),
        ("desktop-max/Cargo.lock", "kestrel-max"),
        ("desktop-max-installer/Cargo.lock", "kestrel-max-installer"),
    ):
        p = root / rel
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")
        if pkg is None:
            new_text, cc = re.subn(r'(?m)^(version\s*=\s*")[^"]*(")', rf'\g<1>{ver}\2', text, count=1)
        else:
            new_text, cc = re.subn(
                rf'(name = "{pkg}"\nversion = ")[^"]*(")',
                rf'\g<1>{ver}\2',
                text,
                count=1,
            )
        if cc != 1:
            raise RuntimeError(f"failed to update version in {rel}")
        write_lf(p, new_text)

if "ios" in scopes:
    for rel in (
        "ios/vpn/AppInfo.plist",
        "ios/vpn/TunnelInfo.plist",
        "ios/vpn/ControlInfo.plist",
    ):
        p = root / rel
        text = p.read_text(encoding="utf-8")
        text, c1 = re.subn(
            r"(<key>CFBundleShortVersionString</key>\s*<string>)[^<]*(</string>)",
            rf"\g<1>{ver}\2",
            text,
            count=1,
        )
        text, c2 = re.subn(
            r"(<key>CFBundleVersion</key>\s*<string>)[^<]*(</string>)",
            rf"\g<1>{build_num}\2",
            text,
            count=1,
        )
        if c1 != 1 or c2 != 1:
            raise RuntimeError(f"failed to update plist versions in {rel}")
        write_lf(p, text)

if "android" in scopes:
    android_gradle = root / "android/app/build.gradle.kts"
    if android_gradle.exists():
        gtext = android_gradle.read_text(encoding="utf-8")
        gtext, gc1 = re.subn(r"(versionCode\s*=\s*)[0-9]+", rf"\g<1>{build_num}", gtext, count=1)
        gtext, gc2 = re.subn(r'(versionName\s*=\s*")[^"]*(")', rf'\g<1>{ver}\2', gtext, count=1)
        if gc1 != 1 or gc2 != 1:
            raise RuntimeError("failed to update Android versions in android/app/build.gradle.kts")
        write_lf(android_gradle, gtext)

print(f"Synced version -> VER={ver} BUILD={build_num} TAG={tag_ver} SCOPES={','.join(sorted(scopes))}")
print("Updated files:")
for f in updated:
    print(f"  - {f}")
PY
