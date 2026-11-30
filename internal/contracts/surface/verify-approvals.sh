#!/bin/sh
# verify-approvals.sh <allowed_signers> <approvals dir>
#
# Prints, one per line, every approval digest whose signature verifies against
# <allowed_signers> in the Management Surface Contract namespace (ADR-0066,
# design §5.4). The trusted workflow runs THIS script from the BASE branch,
# with the BASE allowed-signers file, over the pull request's
# contracts/approvals/*.sig, and passes the output to
# `contractcheck surface -approvals`. A signature by any key not in the BASE
# list approves nothing.
#
# The approved content is the digest itself: `printf %s <digest> | ssh-keygen
# -Y sign -n culvert-mgmt-approval -f <key>`, saved as <digest>.sig. The file
# name is untrusted input, so only a regular file named by exactly 32 lowercase
# hex digits is considered; everything else is ignored.
set -eu

signers=$1
dir=$2
ns=culvert-mgmt-approval

# The signer list must be a regular file, never a symlink: a symlink could
# point the base's trust root at an ungoverned file (ASTRA round 6).
if [ ! -f "$signers" ] || [ -L "$signers" ]; then
	exit 0
fi
[ -d "$dir" ] || exit 0

for sig in "$dir"/*.sig; do
	[ -f "$sig" ] && [ ! -L "$sig" ] || continue
	digest=$(basename "$sig" .sig)
	case "$digest" in
	*[!0-9a-f]* | "") continue ;;
	esac
	[ "${#digest}" -eq 32 ] || continue
	principals=$(ssh-keygen -Y find-principals -f "$signers" -s "$sig" 2>/dev/null) || continue
	for p in $principals; do
		if printf '%s' "$digest" | ssh-keygen -Y verify -f "$signers" -I "$p" -n "$ns" -s "$sig" >/dev/null 2>&1; then
			echo "$digest"
			break
		fi
	done
done
