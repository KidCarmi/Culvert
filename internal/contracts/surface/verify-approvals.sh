#!/bin/sh
# verify-approvals.sh <allowed_signers> <signatures dir> [<namespace>]
#
# Prints, one per line, every digest whose signature verifies against
# <allowed_signers> in <namespace> (ADR-0066, design §5.4 and §16.2). The
# trusted workflow runs THIS script from the BASE branch, with the BASE
# allowed-signers file, twice:
#
#   - culvert-mgmt-approval (the default): over the pull request's
#     contracts/approvals/*.sig, output passed to `contractcheck surface
#     -approvals`;
#   - culvert-standing-policy: over the BASE checkout's
#     contracts/standing-policies/*.sig (never the pull request's), output
#     passed to `contractcheck surface -policy-signatures`. A standing policy
#     authorizes only when its owner signature verifies here, in this run.
#
# A signature by any key not in the BASE list approves nothing, and a
# signature made in one namespace never verifies in the other.
#
# The signed content is the digest itself: `printf %s <digest> | ssh-keygen
# -Y sign -n <namespace> -f <key>`, saved as <digest>.sig. The file name is
# untrusted input, so only a regular file named by exactly 32 lowercase hex
# digits is considered; everything else is ignored.
set -eu

signers=$1
dir=$2
ns=${3:-culvert-mgmt-approval}

# Only the two namespaces the checker knows; anything else is a caller error.
case "$ns" in
culvert-mgmt-approval | culvert-standing-policy) ;;
*)
	echo "verify-approvals.sh: unknown namespace $ns" >&2
	exit 2
	;;
esac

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
