#!/usr/bin/env bash
# Build a release zip from the committed tree (git archive HEAD).
#
#   bin/build.sh github   -> dist/site-login-guard-<version>-github.zip  (GitHub Releases updater kept)
#   bin/build.sh wporg    -> dist/site-login-guard-<version>-wporg.zip   (no updater, for WordPress.org)
#
# The wporg build deletes includes/class-slguard-updater.php, every block between
# "@slguard-updater-start" and "@slguard-updater-end" (its require, the Updates tab, the token
# option), the "Update URI" header and the readme "== Updates ==" section, then refuses to
# finish if anything updater-related is left.
set -euo pipefail

target="${1:-}"
case "$target" in
	github|wporg) ;;
	*) echo "usage: $0 github|wporg" >&2; exit 1 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
slug="site-login-guard"
main="$slug.php"

version="$(grep -m1 -E '^[[:space:]]*\*[[:space:]]*Version:' "$main" | sed -E 's/.*Version:[[:space:]]*//; s/[[:space:]]*$//' | tr -d '\r')"
if [ -z "$version" ]; then
	echo "Could not read Version from $main" >&2
	exit 1
fi
if ! git diff --quiet HEAD -- 2>/dev/null; then
	echo "Note: uncommitted changes are NOT in the zip (built from git archive HEAD)." >&2
fi

native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git archive --format=tar --prefix="$slug/" HEAD | tar -x -C "$tmp"
dir="$tmp/$slug"

if [ "$target" = "wporg" ]; then
	rm -f "$dir/includes/class-slguard-updater.php"
	while IFS= read -r f; do
		sed -i '/@slguard-updater-start/,/@slguard-updater-end/d' "$f"
	done < <(grep -rl '@slguard-updater-start' "$dir" || true)
	sed -i '/^[[:space:]]*\*[[:space:]]*Update URI:/d' "$dir/$main"
	awk 'BEGIN { skip = 0 }
		/^== Updates ==/ { skip = 1; next }
		skip && /^== / { skip = 0 }
		!skip { print }' "$dir/readme.txt" > "$dir/readme.tmp" && mv "$dir/readme.tmp" "$dir/readme.txt"

	if grep -rnE 'SLGUARD_Updater|class-slguard-updater|update_plugins_github|Update URI|slguard_github_token|siteguard_github_token|@slguard-updater|== Updates ==' "$dir"; then
		echo "wporg build: updater leftovers found (above)." >&2
		exit 1
	fi
fi

if command -v php >/dev/null 2>&1; then
	while IFS= read -r f; do
		php -l "$(native "$f")" >/dev/null || { echo "Syntax error in $f" >&2; exit 1; }
	done < <(find "$dir" -name '*.php')
fi

mkdir -p "$root/dist"
out="$root/dist/$slug-$version-$target.zip"
rm -f "$out"
if command -v zip >/dev/null 2>&1; then
	( cd "$tmp" && zip -qrX "$out" "$slug" )
else
	php -r '
		$src = $argv[1]; $out = $argv[2]; $slug = $argv[3];
		$z = new ZipArchive();
		if ( true !== $z->open( $out, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) { fwrite( STDERR, "zip open failed\n" ); exit( 1 ); }
		$base = strlen( rtrim( str_replace( "\\", "/", $src ), "/" ) ) + 1;
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $src . "/" . $slug, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
		$z->addEmptyDir( $slug );
		foreach ( $it as $f ) {
			$p = str_replace( "\\", "/", $f->getPathname() );
			$rel = substr( $p, $base );
			$f->isDir() ? $z->addEmptyDir( $rel ) : $z->addFile( $p, $rel );
		}
		$z->close();
	' "$(native "$tmp")" "$(native "$out")" "$slug"
fi

echo "$out"
