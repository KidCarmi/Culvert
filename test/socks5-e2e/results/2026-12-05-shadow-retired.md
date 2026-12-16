# SOCKS5 real-network E2E — recorded run, 2026-12-05 (shadow retired)

- Code under test: the SWG-901 shadow retirement (`proxy.socks5_policy_mode` retired; SOCKS5 always enforces), the tree of commit `03c733494` merged with main at the time of the run. The real `culvert` binary was built from that checkout with `CGO_ENABLED=0` and go1.27.4.
- Command: `test/socks5-e2e/run.sh --negative-control`, which exited 0.
- Environment: Claude Code cloud container, root, `GOMAXPROCS=2`. Upstream servers on 192.0.2.2 (TEST-NET-1). LDAP: gldap v0.1.14 on 127.0.0.1. curl 8.5.0.
- Modes: `enforce` only, with `socks5_policy_mode` **absent**. E0a and E0b start the binary with the retired `legacy` and `shadow` values.
- Result: **56/56 rows PASS** and **7/7 mutants CAUGHT**, including `f-shadow-accepted` (shadow accepted at load instead of refused), which replaces `f-default-unenforced`.
- The work-directory path in the E0 rows is replaced with `<work>`.


## SOCKS5 real-network E2E — checkout (2026-12-05 10:02 UTC)

Upstream address: 192.0.2.2. Rows: 56 PASS, 0 FAIL.

| Mode | Case | Description | Protocol | Expected | Observed | Also asserted | Result |
|---|---|---|---|---|---|---|---|
| retired | E0a | socks5_policy_mode: legacy (retired) refuses to start | process exit | non-zero exit naming "legacy" was retired | refused: 2026/12/05 10:01:58 Cannot load config file: validate <work>/run-checkout/retired-legacy/config.yaml: proxy.socks5_pol |  | PASS |
| retired | E0b | socks5_policy_mode: shadow (retired) refuses to start | process exit | non-zero exit naming "shadow" was retired | refused: 2026/12/05 10:01:58 Cannot load config file: validate <work>/run-checkout/retired-shadow/config.yaml: proxy.socks5_pol |  | PASS |
| enforce | E1 | startup announces SOCKS5 policy enforcement | process log | SOCKS5 policy: enforce | present |  | PASS |
| enforce | P1 | Allow rule (LDAP user alice) | SOCKS5 | tunnel | tunnel | log OK rule=allow-clean action=Allow id=uid=alice src=corp-ldap; Δrule_hits{allow-clean}=1; Δdecisions{enforce,allow,rule}=1; LDAP: directory saw a successful bind as uid=alice,ou=people,dc=e2e,dc=test | PASS |
| enforce | P1 | Allow rule (LDAP user alice) | HTTP CONNECT | tunnel | tunnel | log OK rule=allow-clean action=Allow id=uid=alice src=corp-ldap | PASS |
| enforce | P1 | Allow rule (LDAP user alice) | SOCKS5 vs CONNECT | same verdict | ALLOW / ALLOW |  | PASS |
| enforce | P2 | Drop rule | SOCKS5 | drop-rst | drop-rst | log POLICY_DROP rule=drop-rule action=Drop id=uid=alice src=corp-ldap; Δrule_hits{drop-rule}=1; Δdecisions{enforce,block,rule}=1 | PASS |
| enforce | P2 | Drop rule | HTTP CONNECT | drop-eof | drop-eof | log POLICY_DROP rule=drop-rule action=Drop id=uid=alice src=corp-ldap | PASS |
| enforce | P2 | Drop rule | SOCKS5 vs CONNECT | same verdict | DROP / DROP |  | PASS |
| enforce | P3 | Block_Page rule | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_BLOCK rule=block-page action=Block_Page id=uid=alice src=corp-ldap; Δrule_hits{block-page}=1; Δdecisions{enforce,block,rule}=1 | PASS |
| enforce | P3 | Block_Page rule | HTTP CONNECT | status-403 | status-403 | log POLICY_BLOCK rule=block-page action=Block_Page id=uid=alice src=corp-ldap | PASS |
| enforce | P3 | Block_Page rule | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | P4 | Redirect rule | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_REDIRECT rule=redirect-rule action=Redirect id=uid=alice src=corp-ldap; Δrule_hits{redirect-rule}=1; Δdecisions{enforce,block,rule}=1 | PASS |
| enforce | P4 | Redirect rule | HTTP CONNECT | status-302 | status-302 | log POLICY_REDIRECT rule=redirect-rule action=Redirect id=uid=alice src=corp-ldap | PASS |
| enforce | P4 | Redirect rule | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | P5 | Allow rule with SSL action Inspect | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_BLOCK rule=inspect-allow action=inspection_unsupported id=uid=alice src=corp-ldap; Δrule_hits{inspect-allow}=1; Δdecisions{enforce,block,inspection_unsupported}=1 | PASS |
| enforce | P5 | Allow rule with SSL action Inspect | HTTP CONNECT | inspected-tls | inspected-tls | log OK rule=inspect-allow action=Allow id=uid=alice src=corp-ldap | PASS |
| enforce | P5 | Allow rule with SSL action Inspect | SOCKS5 vs CONNECT | inspect contract | REFUSE / INSPECT |  | PASS |
| enforce | P6 | No rule matched, default deny (rules exist) | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_DEFAULT_DENY id=uid=alice src=corp-ldap; Δdecisions{enforce,block,default}=1 | PASS |
| enforce | P6 | No rule matched, default deny (rules exist) | HTTP CONNECT | status-403 | status-403 | log POLICY_DEFAULT_DENY id=uid=alice src=corp-ldap | PASS |
| enforce | P6 | No rule matched, default deny (rules exist) | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | P7 | Group+authSource rule: alice in cn=engineering | SOCKS5 | tunnel | tunnel | log OK rule=group-eng-allow action=Allow id=uid=alice src=corp-ldap; Δrule_hits{group-eng-allow}=1; Δdecisions{enforce,allow,rule}=1 | PASS |
| enforce | P7 | Group+authSource rule: alice in cn=engineering | HTTP CONNECT | tunnel | tunnel | log OK rule=group-eng-allow action=Allow id=uid=alice src=corp-ldap | PASS |
| enforce | P7 | Group+authSource rule: alice in cn=engineering | SOCKS5 vs CONNECT | same verdict | ALLOW / ALLOW |  | PASS |
| enforce | P8 | Group rule: bob (cn=finance) falls to Block_Page | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_BLOCK rule=group-others-block action=Block_Page id=uid=bob src=corp-ldap; Δrule_hits{group-others-block}=1; Δdecisions{enforce,block,rule}=1 | PASS |
| enforce | P8 | Group rule: bob (cn=finance) falls to Block_Page | HTTP CONNECT | status-403 | status-403 | log POLICY_BLOCK rule=group-others-block action=Block_Page id=uid=bob src=corp-ldap | PASS |
| enforce | P8 | Group rule: bob (cn=finance) falls to Block_Page | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | P9 | Identity rule: bob's DN allowed | SOCKS5 | tunnel | tunnel | log OK rule=identity-bob-allow action=Allow id=uid=bob src=corp-ldap; Δrule_hits{identity-bob-allow}=1; Δdecisions{enforce,allow,rule}=1 | PASS |
| enforce | P9 | Identity rule: bob's DN allowed | HTTP CONNECT | tunnel | tunnel | log OK rule=identity-bob-allow action=Allow id=uid=bob src=corp-ldap | PASS |
| enforce | P9 | Identity rule: bob's DN allowed | SOCKS5 vs CONNECT | same verdict | ALLOW / ALLOW |  | PASS |
| enforce | P10 | Identity rule: alice falls to Block_Page | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_BLOCK rule=identity-others-block action=Block_Page id=uid=alice src=corp-ldap; Δrule_hits{identity-others-block}=1; Δdecisions{enforce,block,rule}=1 | PASS |
| enforce | P10 | Identity rule: alice falls to Block_Page | HTTP CONNECT | status-403 | status-403 | log POLICY_BLOCK rule=identity-others-block action=Block_Page id=uid=alice src=corp-ldap | PASS |
| enforce | P10 | Identity rule: alice falls to Block_Page | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | P11 | IPv4 literal (ATYP 0x01): no FQDN rule can match, default deny | SOCKS5 | reply-0x02 | reply-0x02 | log POLICY_DEFAULT_DENY id=uid=alice src=corp-ldap; Δdecisions{enforce,block,default}=1; Δsocks5_requests{ipv4}=1 | PASS |
| enforce | P11 | IPv4 literal (ATYP 0x01): no FQDN rule can match, default deny | HTTP CONNECT | status-403 | status-403 | log POLICY_DEFAULT_DENY id=uid=alice src=corp-ldap | PASS |
| enforce | P11 | IPv4 literal (ATYP 0x01): no FQDN rule can match, default deny | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | T1 | Feed-listed domain (with an Allow rule for it) | SOCKS5 | reply-0x02 | reply-0x02 | log THREAT_BLOCKED rule=threatfeed action=threat intelligence (e2e-local) id=uid=alice src=corp-ldap; Δrule_hits{threat-listed-allow}=0; Δthreat_feed_blocked=1; Σdecisions=0 | PASS |
| enforce | T1 | Feed-listed domain (with an Allow rule for it) | HTTP CONNECT | status-403 | status-403 | log THREAT_BLOCKED rule=threatfeed id=uid=alice src=corp-ldap | PASS |
| enforce | T1 | Feed-listed domain (with an Allow rule for it) | SOCKS5 vs CONNECT | same verdict | REFUSE / REFUSE |  | PASS |
| enforce | A1 | LDAP user, wrong password | SOCKS5 | auth-status-0x01 | auth-status-0x01 | log AUTH_FAIL action=invalid_credentials; Δsocks5_auth_failures{invalid_credentials}=1; Δsocks5_auth_failures{provider_not_supported_for_socks5}=0; LDAP: directory rejected the bind as uid=alice,ou=people,dc=e2e,dc=test (49) | PASS |
| enforce | A1 | LDAP user, wrong password | HTTP CONNECT | status-407 | status-407 | log AUTH_FAIL | PASS |
| enforce | A1 | LDAP user, wrong password | SOCKS5 vs CONNECT | same verdict | AUTH_REFUSED / AUTH_REFUSED |  | PASS |
| enforce | A2 | Admin-console credential (local account, not in the directory) | SOCKS5 | auth-status-0x01 | auth-status-0x01 | log AUTH_FAIL action=invalid_credentials; Δsocks5_auth_failures{invalid_credentials}=1; LDAP: directory was asked for (uid=admin) and had no such entry | PASS |
| enforce | A2 | Admin-console credential (local account, not in the directory) | HTTP CONNECT | status-407 | status-407 | log AUTH_FAIL | PASS |
| enforce | A2 | Admin-console credential (local account, not in the directory) | SOCKS5 vs CONNECT | same verdict | AUTH_REFUSED / AUTH_REFUSED |  | PASS |
| enforce | A3 | Unknown user | SOCKS5 | auth-status-0x01 | auth-status-0x01 | log AUTH_FAIL action=invalid_credentials; Δsocks5_auth_failures{invalid_credentials}=1 | PASS |
| enforce | A3 | Unknown user | HTTP CONNECT | status-407 | status-407 | log AUTH_FAIL | PASS |
| enforce | A3 | Unknown user | SOCKS5 vs CONNECT | same verdict | AUTH_REFUSED / AUTH_REFUSED |  | PASS |
| enforce | A4 | Client offers only NO-AUTH / sends no credential | SOCKS5 | method-0xff | method-0xff |  | PASS |
| enforce | A4 | Client offers only NO-AUTH / sends no credential | HTTP CONNECT | status-407 | status-407 | log AUTH_FAIL | PASS |
| enforce | A4 | Client offers only NO-AUTH / sends no credential | SOCKS5 vs CONNECT | same verdict | AUTH_REFUSED / AUTH_REFUSED |  | PASS |
| enforce | C1 | golang.org/x/net/proxy SOCKS5 client, alice -> allow.e2e.test | SOCKS5 (x/net) | hello-from-upstream | hello-from-upstream |  | PASS |
| enforce | C2 | golang.org/x/net/proxy, admin-console credential | SOCKS5 (x/net) | error: username/password authentication failed | error: username/password authentication failed |  | PASS |
| enforce | C3 | curl --socks5-hostname, alice -> allow.e2e.test | SOCKS5 (curl) | exit 0, hello-from-upstream | exit 0, hello-from-upstream |  | PASS |
| enforce | C4 | curl --socks5-hostname, alice -> malware.e2e.test (feed-listed) | SOCKS5 (curl) | exit 97, reply (2) | exit 97, curl: (97) Can't complete SOCKS5 connection to malware.e2e.test. (2) |  | PASS |
| enforce | E2 | threat feed served from the local DB only (no public feed sync) | process log | no URLhaus/OpenPhish sync line | none |  | PASS |


## Negative controls (2026-12-05 10:07 UTC)

| Mutant | Verdict | Failing rows (mode case protocol) |
|---|---|---|
| a-skip-threat-feed | CAUGHT | enforce T1 SOCKS5,enforce T1 SOCKS5 vs CONNECT,enforce C4 SOCKS5 (curl) |
| b-inspect-tunnels-uninspected | CAUGHT | enforce P5 SOCKS5,enforce P5 SOCKS5 vs CONNECT |
| c-admin-credential-on-socks5 | CAUGHT | enforce A2 SOCKS5,enforce A2 HTTP CONNECT,enforce C2 SOCKS5 (x/net) |
| d-skip-enforce | CAUGHT | enforce P1 SOCKS5,enforce P2 SOCKS5,enforce P2 SOCKS5 vs CONNECT,enforce P3 SOCKS5,enforce P3 SOCKS5 vs CONNECT,enforce P4 SOCKS5,enforce P4 SOCKS5 vs CONNECT,enforce P5 SOCKS5,enforce P5 SOCKS5 vs CONNECT,enforce P6 SOCKS5,enforce P6 SOCKS5 vs CONNECT,enforce P7 SOCKS5,enforce P8 SOCKS5,enforce P8 SOCKS5 vs CONNECT,enforce P9 SOCKS5,enforce P10 SOCKS5,enforce P10 SOCKS5 vs CONNECT,enforce P11 SOCKS5,enforce P11 SOCKS5 vs CONNECT |
| e-drop-identity | CAUGHT | enforce P7 SOCKS5,enforce P7 SOCKS5 vs CONNECT,enforce P9 SOCKS5,enforce P9 SOCKS5 vs CONNECT |
| f-shadow-accepted | CAUGHT | retired E0b process exit |
| g-legacy-accepted | CAUGHT | retired E0a process exit |
