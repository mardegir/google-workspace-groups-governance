import csv
import os
import sys
from collections import defaultdict

SECURITY_PREFIXES = ("sec-", "admin-", "role-")


def read_csv(path):
    if not path or not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def get_ci(row, *candidates, default=""):
    lower_map = {k.lower(): v for k, v in row.items() if k}
    for key in candidates:
        if key.lower() in lower_map and lower_map[key.lower()] != "":
            return lower_map[key.lower()]
    return default


def truthy(val):
    return str(val).strip().lower() in ("true", "1", "yes")


def is_security_group(email):
    return email.startswith(SECURITY_PREFIXES)


def main():
    raw_dir = sys.argv[1] if len(sys.argv) > 1 else "./raw_export"
    baseline_path = sys.argv[2] if len(sys.argv) > 2 else ""

    domains = read_csv(os.path.join(raw_dir, "domains.csv"))
    groups = read_csv(os.path.join(raw_dir, "groups.csv"))
    members = read_csv(os.path.join(raw_dir, "group_members.csv"))
    settings = read_csv(os.path.join(raw_dir, "group_settings.csv"))
    baseline = read_csv(baseline_path)

    internal_domains = set()
    for d in domains:
        dname = get_ci(d, "domainName", "domain").strip().lower()
        if dname:
            internal_domains.add(dname)
    for g in groups:
        em = get_ci(g, "email").strip().lower()
        if "@" in em:
            internal_domains.add(em.split("@")[-1])

    members_by_group = defaultdict(list)
    owners_count = defaultdict(int)
    nested_edges = []
    external_members = []
    live_map = {}

    for m in members:
        grp = get_ci(m, "group").strip().lower()
        email = get_ci(m, "email").strip().lower()
        role = get_ci(m, "role", default="MEMBER").strip().upper()
        mtype = get_ci(m, "type", default="USER").strip().upper()
        if not grp or not email:
            continue

        members_by_group[grp].append((email, role, mtype))
        live_map[(grp, email)] = role

        if role == "OWNER":
            owners_count[grp] += 1
        if mtype == "GROUP":
            nested_edges.append((grp, email))
        elif internal_domains and "@" in email and email.split("@")[-1] not in internal_domains:
            external_members.append((grp, email, role))

    empty_groups = []
    no_owner_groups = []
    for g in groups:
        grp = get_ci(g, "email").strip().lower()
        if not grp:
            continue
        direct_cnt = str(get_ci(g, "directMembersCount", default="")).strip()
        if len(members_by_group[grp]) == 0 and direct_cnt in ("", "0"):
            empty_groups.append(grp)
        elif owners_count[grp] == 0:
            no_owner_groups.append(grp)

    setting_findings = []
    for s in settings:
        grp = get_ci(s, "email").strip().lower()
        if not grp:
            continue
        sec = is_security_group(grp)

        if truthy(get_ci(s, "allowExternalMembers")):
            sev = "HIGH" if sec else "MEDIUM"
            setting_findings.append((sev, grp, "allowExternalMembers=true"))

        who_join = get_ci(s, "whoCanJoin").strip().upper()
        if who_join in ("ANYONE_CAN_JOIN", "ALL_IN_DOMAIN_CAN_JOIN"):
            sev = "HIGH" if (who_join == "ANYONE_CAN_JOIN" or sec) else "MEDIUM"
            setting_findings.append((sev, grp, f"whoCanJoin={who_join}"))

        who_view_m = get_ci(s, "whoCanViewMembership").strip().upper()
        if who_view_m == "ANYONE_CAN_VIEW":
            setting_findings.append(("HIGH", grp, f"whoCanViewMembership={who_view_m}"))
        elif who_view_m == "ALL_IN_DOMAIN_CAN_VIEW" and sec:
            setting_findings.append(("MEDIUM", grp, f"whoCanViewMembership={who_view_m}"))

        who_post = get_ci(s, "whoCanPostMessage").strip().upper()
        if who_post == "ANYONE_CAN_POST":
            setting_findings.append(("HIGH", grp, f"whoCanPostMessage={who_post}"))
        elif who_post == "ALL_IN_DOMAIN_CAN_POST" and sec:
            setting_findings.append(("MEDIUM", grp, f"whoCanPostMessage={who_post}"))

        who_disc = get_ci(s, "whoCanDiscoverGroup").strip().upper()
        if who_disc == "ANYONE_CAN_DISCOVER":
            setting_findings.append(("HIGH", grp, f"whoCanDiscoverGroup={who_disc}"))

    drift_missing = []
    drift_unexpected = []
    drift_role = []
    managed_groups = set()
    if baseline:
        expected_map = {}
        for b in baseline:
            grp = get_ci(b, "group").strip().lower()
            email = get_ci(b, "email").strip().lower()
            role = get_ci(b, "role", default="MEMBER").strip().upper()
            if grp and email:
                expected_map[(grp, email)] = role
                managed_groups.add(grp)

        for (grp, email), exp_role in sorted(expected_map.items()):
            if (grp, email) not in live_map:
                drift_missing.append((grp, email, exp_role))
            elif live_map[(grp, email)] != exp_role:
                drift_role.append((grp, email, exp_role, live_map[(grp, email)]))

        for (grp, email), live_role in sorted(live_map.items()):
            if grp in managed_groups and (grp, email) not in expected_map:
                drift_unexpected.append((grp, email, live_role))

    print("\n============= GWS GROUPS GOVERNANCE AUDIT SUMMARY =============")
    print(f"Internal domains recognized:  {len(internal_domains)}")
    print(f"Total groups audited:         {len(groups)}")
    print(f"Total membership records:     {len(live_map)}")
    print(f"Group settings exported:      {len(settings)}")
    print(f"Empty groups:                 {len(empty_groups)}")
    for grp in empty_groups:
        print(f"  [LOW]  EMPTY_GROUP -> {grp}")
    print(f"Groups without OWNER:         {len(no_owner_groups)}")
    for grp in no_owner_groups:
        print(f"  [MED]  NO_OWNER -> {grp}")
    print(f"Nested groups (type=GROUP):   {len(nested_edges)}")
    for parent, child in nested_edges:
        print(f"  [MED]  NESTED_GROUP -> {parent} contains {child}")
    print(f"External USER members:        {len(external_members)}")
    for grp, email, role in external_members:
        print(f"  [HIGH] EXTERNAL_MEMBER -> {grp} has {email} ({role})")

    print(f"Settings policy findings:     {len(setting_findings)}")
    for sev, grp, detail in sorted(setting_findings):
        print(f"  [{sev:<4}] SETTING -> {grp}: {detail}")

    print("---------------------------------------------------------------")
    if baseline:
        print(f"IAM Drift check (managed groups: {len(managed_groups)})")
        print(f"  Missing approved members:   {len(drift_missing)}")
        for grp, email, exp_role in drift_missing:
            print(f"    [DRIFT:MISSING]    {grp} <- {email} (expected {exp_role})")
        print(f"  Unexpected live members:    {len(drift_unexpected)}")
        for grp, email, live_role in drift_unexpected:
            print(f"    [DRIFT:UNEXPECTED] {grp} <- {email} (found {live_role})")
        print(f"  Role mismatches:            {len(drift_role)}")
        for grp, email, exp_role, live_role in drift_role:
            print(f"    [DRIFT:ROLE]       {grp} <- {email} (expected {exp_role}, found {live_role})")
    else:
        print("IAM Drift check: SKIPPED (no baseline CSV provided)")
    print("===============================================================\n")


if __name__ == "__main__":
    main()
