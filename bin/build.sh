#!/usr/bin/env bash
# Build dist/siteguard-security-<version>.zip (folder siteguard-security/) from git archive HEAD.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
slug="siteguard-security"
version="$(grep -m1 -E '^[[:space:]]*\*[[:space:]]*Version:' "$slug.php" | sed -E 's/.*Version:[[:space:]]*//; s/[[:space:]]*$//' | tr -d '\r')"
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git archive --format=tar --prefix="$slug/" HEAD | tar -x -C "$tmp"
if command -v php >/dev/null 2>&1; then
	while IFS= read -r f; do php -l "$(native "$f")" >/dev/null || { echo "Syntax error in $f" >&2; exit 1; }; done < <(find "$tmp/$slug" -name '*.php')
fi
mkdir -p "$root/dist"
out="$root/dist/$slug-$version.zip"
rm -f "$out"
if command -v zip >/dev/null 2>&1; then
	( cd "$tmp" && zip -qrX "$out" "$slug" )
else
	php -r '
		$src = $argv[1]; $out = $argv[2]; $slug = $argv[3];
		$z = new ZipArchive();
		if ( true !== $z->open( $out, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) { exit( 1 ); }
		$base = strlen( rtrim( str_replace( "\\", "/", $src ), "/" ) ) + 1;
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $src . "/" . $slug, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
		$z->addEmptyDir( $slug );
		foreach ( $it as $f ) { $p = str_replace( "\\", "/", $f->getPathname() ); $rel = substr( $p, $base ); $f->isDir() ? $z->addEmptyDir( $rel ) : $z->addFile( $p, $rel ); }
		$z->close();
	' "$(native "$tmp")" "$(native "$out")" "$slug"
fi
echo "$out"
