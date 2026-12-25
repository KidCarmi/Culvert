#!/bin/sh
# Records which Alpine packages an image carries and where their source is.
#
#   apk-source-inventory.sh <apk-database> <out>
#
# <apk-database> is /lib/apk/db/installed of the image being built. The record
# gives, for every installed package, the exact version, the licence Alpine
# states, the source package it was built from and the commit of the Alpine
# aports repository that built it. That commit is what a request for the
# source of a GPL package has to be answered with, and it cannot be recovered
# later: the runtime stage runs `apk upgrade`, so the versions in an image are
# whatever the mirror served on the day it was built.
#
# A package without a version, licence or commit fails the build. An incomplete
# record would look complete to whoever reads it.
set -eu

db="${1:?usage: apk-source-inventory.sh <apk-database> <out>}"
out="${2:?usage: apk-source-inventory.sh <apk-database> <out>}"

if [ ! -s "$db" ]; then
	echo "ERROR: apk-source-inventory: $db is missing or empty" >&2
	exit 1
fi

rows="$(mktemp)"
trap 'rm -f "$rows"' EXIT

if ! awk '
	function flush() {
		if (p == "") return
		if (v == "" || l == "" || c == "") bad = bad " " p
		printf "%s\t%s\t%s\t%s\t%s\n", p, v, l, (o == "" ? p : o), c
		n++
		p = v = l = o = c = ""
	}
	/^P:/ { p = substr($0, 3) }
	/^V:/ { v = substr($0, 3) }
	/^L:/ { l = substr($0, 3) }
	/^o:/ { o = substr($0, 3) }
	/^c:/ { c = substr($0, 3) }
	/^$/  { flush() }
	END {
		flush()
		if (n == 0) { print "ERROR: apk-source-inventory: no packages in the database" > "/dev/stderr"; exit 1 }
		if (bad != "") { print "ERROR: apk-source-inventory: no version, licence or commit recorded for:" bad > "/dev/stderr"; exit 1 }
	}
' "$db" > "$rows"; then
	rm -f "$out"
	exit 1
fi

{
	echo "# Alpine Linux packages in this image, read from its package database when"
	echo "# the image was built. Tab-separated columns:"
	echo "#   package, version, licence as Alpine states it, source package, aports commit"
	echo "#"
	echo "# The build recipe of a package, which names and verifies its upstream"
	echo "# source, is the directory of its source package in the Alpine aports"
	echo "# repository at the commit given:"
	echo "#   https://gitlab.alpinelinux.org/alpine/aports/-/tree/<aports commit>"
	echo "#"
	echo "# Packages under the GNU General Public License are conveyed here in binary"
	echo "# form. The licence text is GPL-2.0-only.txt beside this file. This file is"
	echo "# a record of what is conveyed; it is not itself a written offer of source."
	LC_ALL=C sort "$rows"
} > "$out"
