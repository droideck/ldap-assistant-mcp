#!/bin/bash -e

# ds-blog-demo.sh — Blog demo environment for LDAP Assistant MCP
#
# Creates two 389 DS suppliers with deliberate config drift to produce
# realistic archive-vs-prod comparison scenarios for blog screenshots.
#
# Narrative:
#   supplier1 — Properly configured production server (best practices)
#   supplier2 — Older install with drifted config, packaged as SOS report
#
#   supplier2's backstory: password scheme was never upgraded, audit logging
#   was never enabled, and someone lowered the purge delay during
#   troubleshooting and forgot to revert.
#
# Config drift:
#   ┌───────────────────────┬──────────────────┬─────────────────┐
#   │        Setting        │ supplier1 (prod) │ supplier2 (SOS) │
#   ├───────────────────────┼──────────────────┼─────────────────┤
#   │ passwordStorageScheme │ PBKDF2_SHA256    │ SSHA            │
#   │ Audit logging         │ on               │ off             │
#   │ Retro Changelog       │ enabled          │ disabled        │
#   │ Purge delay           │ 7 days           │ 2 days          │
#   └───────────────────────┴──────────────────┴─────────────────┘
#
# Findings:
#   - DSCLE0002 (HIGH) — SSHA password storage (from SOS healthcheck)
#   - notes=A in access log — unindexed search on description
#   - Audit logging disabled (MEDIUM) — from validate_configuration
#
# Usage:
#   scripts/ds-blog-demo.sh create    # Build everything
#   scripts/ds-blog-demo.sh remove    # Tear down
#   scripts/ds-blog-demo.sh status    # Show state

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

source "$SCRIPT_DIR/ds-common.sh"

# ── Configuration ──────────────────────────────────────────────────

DS_PASSWORD="Secret.123"
DS_BASE_DN="dc=example,dc=com"

# Container names
S1_NAME="ds-blog-supplier1"
S2_NAME="ds-blog-supplier2"

# Ports (avoid dev:3389-3391, test:33891-33893, local:34891-34892)
S1_LDAP=4389
S1_LDAPS=4636
S2_LDAP=4390
S2_LDAPS=4637

# Output paths
SOS_DIR="/tmp/sosreport-supplier2-mcp-demo"
S1_BASELINE_DIR="/tmp/ds-blog-supplier1-baseline"
DEMO_SERVERS_JSON="$REPO_ROOT/demo-servers.json"

# ── Usage ──────────────────────────────────────────────────────────

print_usage() {
    cat <<EOF
Usage: scripts/ds-blog-demo.sh [command]

Commands:
  create   Create the blog demo environment (default)
  remove   Remove all containers, volumes, and extracted data
  status   Show current state
  help     Show this help

Creates two replicating 389 DS instances:
  supplier1  ldap://localhost:$S1_LDAP  Production baseline (properly configured)
  supplier2  ldap://localhost:$S2_LDAP  Drifted config → packaged as SOS report

After 'create':
  supplier1 stays running (live)
  supplier2 is stopped and its data is at $SOS_DIR

  demo-servers.json is generated with:
    supplier1           LIVE     ldap://localhost:$S1_LDAP
    supplier1-baseline  ARCHIVE  $S1_BASELINE_DIR (dse.ldif snapshot)
    supplier2-sos       ARCHIVE  $SOS_DIR (full SOS layout)

Screenshot workflow:
  Screenshot 1 — analyze_archive + validate_configuration on supplier2-sos
  Screenshot 2 — compare_dse_configs supplier1-baseline vs supplier2-sos
EOF
}

# ── Sample data ────────────────────────────────────────────────────

add_sample_data() {
    local name=$1

    echo "  Adding sample users..."

    docker exec -i "$name" ldapadd \
        -H ldap://localhost:3389 \
        -D "cn=Directory Manager" \
        -w "$DS_PASSWORD" \
        -x 2>/dev/null <<EOF || true
dn: uid=jsmith,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: jsmith
cn: John Smith
sn: Smith
givenName: John
mail: jsmith@example.com
title: Backend Team Lead
departmentNumber: Engineering
description: Backend team lead, joined 2019. Oversees API services.
userPassword: password123

dn: uid=mjones,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: mjones
cn: Maria Jones
sn: Jones
givenName: Maria
mail: mjones@example.com
title: Systems Administrator
departmentNumber: Operations
description: On-call rotation lead, primary contact for infra issues
userPassword: password123

dn: uid=bwilson,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: bwilson
cn: Brian Wilson
sn: Wilson
givenName: Brian
mail: bwilson@example.com
title: Security Analyst
departmentNumber: Security
description: Handles quarterly access reviews and compliance audits
userPassword: password123

dn: uid=alee,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: alee
cn: Alice Lee
sn: Lee
givenName: Alice
mail: alee@example.com
title: Frontend Developer
departmentNumber: Engineering
description: React and TypeScript specialist, UI component library owner
userPassword: password123

dn: uid=rgarcia,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: rgarcia
cn: Roberto Garcia
sn: Garcia
givenName: Roberto
mail: rgarcia@example.com
title: Database Administrator
departmentNumber: Operations
description: PostgreSQL and LDAP infrastructure, backup rotation owner
userPassword: password123

dn: uid=kpatel,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: kpatel
cn: Kavita Patel
sn: Patel
givenName: Kavita
mail: kpatel@example.com
title: QA Engineer
departmentNumber: Engineering
description: Integration test framework maintainer
userPassword: password123

dn: uid=dkim,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: dkim
cn: David Kim
sn: Kim
givenName: David
mail: dkim@example.com
title: DevOps Engineer
departmentNumber: Operations
description: CI/CD pipeline owner, container infrastructure
userPassword: password123

dn: uid=schen,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: schen
cn: Sarah Chen
sn: Chen
givenName: Sarah
mail: schen@example.com
title: Product Manager
departmentNumber: Product
description: Identity platform roadmap, stakeholder for directory services
userPassword: password123

dn: uid=twright,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: twright
cn: Tom Wright
sn: Wright
givenName: Tom
mail: twright@example.com
title: Support Engineer
departmentNumber: Support
description: Tier 2 escalation contact for authentication issues
userPassword: password123

dn: uid=lmartinez,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: lmartinez
cn: Lisa Martinez
sn: Martinez
givenName: Lisa
mail: lmartinez@example.com
title: Network Engineer
departmentNumber: Operations
description: Firewall rules and DNS for directory services
userPassword: password123

dn: uid=mwong,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: mwong
cn: Michael Wong
sn: Wong
givenName: Michael
mail: mwong@example.com
title: Software Architect
departmentNumber: Engineering
description: LDAP schema design, directory tree structure decisions
userPassword: password123

dn: uid=rjohnson,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: rjohnson
cn: Rachel Johnson
sn: Johnson
givenName: Rachel
mail: rjohnson@example.com
title: Release Manager
departmentNumber: Engineering
description: Coordinates release train, manages deployment windows
userPassword: password123

dn: uid=pthomas,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: pthomas
cn: Paul Thomas
sn: Thomas
givenName: Paul
mail: pthomas@example.com
title: SRE Lead
departmentNumber: Operations
description: Reliability lead for identity services, SLO owner
userPassword: password123

dn: uid=nhall,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: nhall
cn: Nancy Hall
sn: Hall
givenName: Nancy
mail: nhall@example.com
title: Technical Writer
departmentNumber: Product
description: Documentation for directory services and auth integrations
userPassword: password123

dn: uid=old_admin,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: old_admin
cn: Former Admin
sn: Admin
givenName: Former
mail: old_admin@example.com
title: Former Directory Admin
description: Account disabled after role change - Q3 2024
userPassword: oldpassword
nsAccountLock: true

dn: uid=temp_contractor,ou=people,$DS_BASE_DN
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: temp_contractor
cn: Temp Contractor
sn: Contractor
givenName: Temp
mail: contractor@vendor.com
title: Contractor
description: Temporary access for migration project - expired
userPassword: temppass
nsAccountLock: true
EOF

    echo "  Adding groups..."

    docker exec -i "$name" ldapadd \
        -H ldap://localhost:3389 \
        -D "cn=Directory Manager" \
        -w "$DS_PASSWORD" \
        -x 2>/dev/null <<EOF || true
dn: cn=admins,ou=groups,$DS_BASE_DN
objectClass: top
objectClass: groupOfNames
cn: admins
description: Directory service administrators
member: uid=jsmith,ou=people,$DS_BASE_DN
member: uid=mjones,ou=people,$DS_BASE_DN
member: uid=rgarcia,ou=people,$DS_BASE_DN

dn: cn=developers,ou=groups,$DS_BASE_DN
objectClass: top
objectClass: groupOfNames
cn: developers
description: Development team members
member: uid=alee,ou=people,$DS_BASE_DN
member: uid=kpatel,ou=people,$DS_BASE_DN
member: uid=mwong,ou=people,$DS_BASE_DN
member: uid=rjohnson,ou=people,$DS_BASE_DN
member: uid=jsmith,ou=people,$DS_BASE_DN

dn: cn=ops-team,ou=groups,$DS_BASE_DN
objectClass: top
objectClass: groupOfNames
cn: ops-team
description: Operations and infrastructure team
member: uid=mjones,ou=people,$DS_BASE_DN
member: uid=dkim,ou=people,$DS_BASE_DN
member: uid=lmartinez,ou=people,$DS_BASE_DN
member: uid=pthomas,ou=people,$DS_BASE_DN
member: uid=rgarcia,ou=people,$DS_BASE_DN
EOF

    echo "  Added 16 users (14 active + 2 locked) and 3 groups"
}

# ── Server configuration ──────────────────────────────────────────

configure_supplier1() {
    echo "  Applying production configuration..."

    # Strong password storage scheme
    docker exec "$S1_NAME" dsconf localhost config replace \
        passwordStorageScheme=PBKDF2_SHA256 2>/dev/null || true
    docker exec "$S1_NAME" dsconf localhost config replace \
        nsslapd-rootpwstoragescheme=PBKDF2_SHA256 2>/dev/null || true

    # Enable audit logging
    docker exec "$S1_NAME" dsconf localhost config replace \
        nsslapd-auditlog-logging-enabled=on 2>/dev/null || true

    # Restrict anonymous access to rootdse only
    docker exec "$S1_NAME" dsconf localhost config replace \
        nsslapd-allow-anonymous-access=rootdse 2>/dev/null || true

    # Enable retro changelog plugin
    docker exec "$S1_NAME" dsconf localhost plugin retro-changelog enable \
        2>/dev/null || true

    echo "  Done: PBKDF2_SHA256, audit=on, anon=rootdse, retro-changelog=on"
}

configure_supplier2() {
    echo "  Applying drifted configuration..."

    # Weak password storage (simulates never-upgraded older install)
    docker exec "$S2_NAME" dsconf localhost config replace \
        passwordStorageScheme=SSHA 2>/dev/null || true
    docker exec "$S2_NAME" dsconf localhost config replace \
        nsslapd-rootpwstoragescheme=SSHA 2>/dev/null || true

    # Anonymous access wide open (never locked down)
    docker exec "$S2_NAME" dsconf localhost config replace \
        nsslapd-allow-anonymous-access=on 2>/dev/null || true

    # Disable access log buffering (someone turned it off debugging a problem)
    docker exec "$S2_NAME" dsconf localhost config replace \
        nsslapd-accesslog-logbuffering=off 2>/dev/null || true

    # Audit logging: deliberately leave OFF (default — never enabled)
    # Retro changelog: deliberately leave DISABLED (default)

    echo "  Done: SSHA, audit=off, anon=on, log-buffering=off, retro-changelog=off"
}

# ── Replication ────────────────────────────────────────────────────

setup_replication() {
    echo "  Enabling replication on supplier1 (ID=1)..."
    docker exec "$S1_NAME" dsconf localhost replication enable \
        --suffix="$DS_BASE_DN" \
        --role=supplier \
        --replica-id=1 \
        --bind-dn="cn=replication manager,cn=config" \
        --bind-passwd="$DS_PASSWORD" 2>/dev/null || true

    echo "  Enabling replication on supplier2 (ID=2)..."
    docker exec "$S2_NAME" dsconf localhost replication enable \
        --suffix="$DS_BASE_DN" \
        --role=supplier \
        --replica-id=2 \
        --bind-dn="cn=replication manager,cn=config" \
        --bind-passwd="$DS_PASSWORD" 2>/dev/null || true

    sleep 2

    # Purge delay: 7 days on prod, 2 days on drifted
    echo "  Setting purge delays..."
    docker exec "$S1_NAME" dsconf localhost replication set \
        --suffix="$DS_BASE_DN" \
        --repl-purge-delay=604800 2>/dev/null || true

    docker exec "$S2_NAME" dsconf localhost replication set \
        --suffix="$DS_BASE_DN" \
        --repl-purge-delay=172800 2>/dev/null || true

    # Create agreements
    echo "  Creating replication agreements..."
    docker exec "$S1_NAME" dsconf localhost repl-agmt create \
        --suffix="$DS_BASE_DN" \
        --host="host.docker.internal" \
        --port="$S2_LDAP" \
        --bind-dn="cn=replication manager,cn=config" \
        --bind-passwd="$DS_PASSWORD" \
        --bind-method=SIMPLE \
        --conn-protocol=LDAP \
        "to-supplier2" 2>&1 || echo "    Warning: agreement creation may have failed"

    docker exec "$S2_NAME" dsconf localhost repl-agmt create \
        --suffix="$DS_BASE_DN" \
        --host="host.docker.internal" \
        --port="$S1_LDAP" \
        --bind-dn="cn=replication manager,cn=config" \
        --bind-passwd="$DS_PASSWORD" \
        --bind-method=SIMPLE \
        --conn-protocol=LDAP \
        "to-supplier1" 2>&1 || echo "    Warning: agreement creation may have failed"

    # Initialize from supplier1 to supplier2
    sleep 1
    docker exec "$S1_NAME" dsconf localhost repl-agmt init \
        --suffix="$DS_BASE_DN" \
        "to-supplier2" 2>&1 || echo "    Warning: init may have failed"

    echo "  Replication configured (supplier1 purge=7d, supplier2 purge=2d)"
}

# ── Log activity ───────────────────────────────────────────────────

generate_log_activity() {
    echo "  Generating normal search activity..."

    # Normal indexed searches (for baseline stats)
    for i in $(seq 1 20); do
        docker exec "$S2_NAME" ldapsearch -x -H ldap://localhost:3389 \
            -D "cn=Directory Manager" -w "$DS_PASSWORD" \
            -b "$DS_BASE_DN" "(uid=jsmith)" cn mail >/dev/null 2>&1 || true

        docker exec "$S2_NAME" ldapsearch -x -H ldap://localhost:3389 \
            -D "cn=Directory Manager" -w "$DS_PASSWORD" \
            -b "$DS_BASE_DN" "(cn=admins)" member >/dev/null 2>&1 || true
    done

    echo "  Generating unindexed searches (notes=A)..."

    # Unindexed searches on description (not indexed by default)
    for i in $(seq 1 30); do
        docker exec "$S2_NAME" ldapsearch -x -H ldap://localhost:3389 \
            -D "cn=Directory Manager" -w "$DS_PASSWORD" \
            -b "$DS_BASE_DN" "(description=*team*)" dn >/dev/null 2>&1 || true

        docker exec "$S2_NAME" ldapsearch -x -H ldap://localhost:3389 \
            -D "cn=Directory Manager" -w "$DS_PASSWORD" \
            -b "$DS_BASE_DN" "(description=*lead*)" dn >/dev/null 2>&1 || true
    done

    echo "  Generated 40 indexed + 60 unindexed searches"
}

# ── Healthcheck ────────────────────────────────────────────────────

capture_healthcheck() {
    echo "  Running dsctl healthcheck on supplier2..."

    local hc_output
    hc_output=$(docker exec "$S2_NAME" dsctl localhost healthcheck 2>&1) || true

    # Save for SOS report packaging
    echo "$hc_output" > /tmp/ds-blog-healthcheck-output.txt

    # Show summary
    local finding_count
    finding_count=$(echo "$hc_output" | grep -c "^DS" 2>/dev/null || echo "0")
    echo "  Healthcheck complete ($finding_count finding(s))"
}

# ── SOS report packaging ──────────────────────────────────────────

package_sos_report() {
    echo "  Creating SOS report directory structure..."

    rm -rf "$SOS_DIR"
    mkdir -p "$SOS_DIR/etc/dirsrv/slapd-localhost"
    mkdir -p "$SOS_DIR/var/log/dirsrv/slapd-localhost"
    mkdir -p "$SOS_DIR/sos_commands/dirsrv"

    # Copy dse.ldif
    docker cp "$S2_NAME:/etc/dirsrv/slapd-localhost/dse.ldif" \
        "$SOS_DIR/etc/dirsrv/slapd-localhost/dse.ldif"

    # Copy log files
    for log in access errors audit; do
        docker cp "$S2_NAME:/var/log/dirsrv/slapd-localhost/$log" \
            "$SOS_DIR/var/log/dirsrv/slapd-localhost/$log" 2>/dev/null || true
    done

    # Copy healthcheck output
    if [ -f /tmp/ds-blog-healthcheck-output.txt ]; then
        cp /tmp/ds-blog-healthcheck-output.txt \
            "$SOS_DIR/sos_commands/dirsrv/dsctl_localhost_healthcheck"
        rm -f /tmp/ds-blog-healthcheck-output.txt
    fi

    # Stop supplier2 (SOS reports come from stopped servers)
    echo "  Stopping supplier2..."
    docker stop "$S2_NAME" >/dev/null 2>&1

    echo "  SOS report: $SOS_DIR"
    echo "  Contents:"
    find "$SOS_DIR" -type f | sort | sed 's|^|    |'
}

# ── Supplier1 baseline (for comparison) ───────────────────────────

extract_supplier1_baseline() {
    rm -rf "$S1_BASELINE_DIR"
    mkdir -p "$S1_BASELINE_DIR/etc/dirsrv/slapd-localhost"

    # Just dse.ldif — enough for compare_dse_configs
    docker cp "$S1_NAME:/etc/dirsrv/slapd-localhost/dse.ldif" \
        "$S1_BASELINE_DIR/etc/dirsrv/slapd-localhost/dse.ldif"

    echo "  Baseline snapshot: $S1_BASELINE_DIR"
}

# ── Config generation ─────────────────────────────────────────────

generate_demo_config() {
    cat > "$DEMO_SERVERS_JSON" <<EOF
{
  "servers": [
    {
      "name": "supplier1",
      "ldap_url": "ldap://localhost:$S1_LDAP",
      "base_dn": "$DS_BASE_DN",
      "bind_dn": "cn=Directory Manager",
      "bind_password": "$DS_PASSWORD",
      "provider_type": "389ds"
    },
    {
      "name": "supplier1-baseline",
      "provider_type": "389ds",
      "is_archive": true,
      "archive_path": "$S1_BASELINE_DIR"
    },
    {
      "name": "supplier2-sos",
      "provider_type": "389ds",
      "is_archive": true,
      "archive_path": "$SOS_DIR"
    }
  ]
}
EOF
    chmod 600 "$DEMO_SERVERS_JSON"
    echo "  Created $DEMO_SERVERS_JSON"
}

# ── Main commands ─────────────────────────────────────────────────

create_all() {
    require_docker

    echo "============================================"
    echo "  LDAP Assistant MCP — Blog Demo Setup"
    echo "============================================"
    echo ""

    # ── Step 1: Create supplier1 ──
    echo "[1/9] Creating supplier1 (production baseline)..."
    create_ds_container "$S1_NAME" "$S1_LDAP" "$S1_LDAPS" "$DS_PASSWORD" "$DS_BASE_DN"
    if ! wait_for_ds "$S1_NAME"; then
        echo "  ERROR: supplier1 failed to start"; exit 1
    fi
    sleep 3
    if ! wait_for_auth "$S1_NAME" "$DS_PASSWORD"; then
        echo "  ERROR: supplier1 auth failed"; exit 1
    fi
    create_backend "$S1_NAME" "$DS_BASE_DN"
    create_base_ous "$S1_NAME" "$DS_BASE_DN" "$DS_PASSWORD"
    echo "  supplier1 ready"
    echo ""

    # ── Step 2: Create supplier2 ──
    echo "[2/9] Creating supplier2 (drifted server)..."
    create_ds_container "$S2_NAME" "$S2_LDAP" "$S2_LDAPS" "$DS_PASSWORD" "$DS_BASE_DN"
    if ! wait_for_ds "$S2_NAME"; then
        echo "  ERROR: supplier2 failed to start"; exit 1
    fi
    sleep 3
    if ! wait_for_auth "$S2_NAME" "$DS_PASSWORD"; then
        echo "  ERROR: supplier2 auth failed"; exit 1
    fi
    create_backend "$S2_NAME" "$DS_BASE_DN"
    create_base_ous "$S2_NAME" "$DS_BASE_DN" "$DS_PASSWORD"
    echo "  supplier2 ready"
    echo ""

    # ── Step 3: Configure supplier1 (prod) ──
    echo "[3/9] Configuring supplier1 (production best practices)..."
    configure_supplier1
    echo ""

    # ── Step 4: Configure supplier2 (drifted) ──
    echo "[4/9] Configuring supplier2 (drifted)..."
    configure_supplier2
    echo ""

    # ── Step 5: Add sample data ──
    echo "[5/9] Adding sample data to supplier1..."
    add_sample_data "$S1_NAME"
    echo ""

    # ── Step 6: Set up replication ──
    echo "[6/9] Setting up two-way replication..."
    setup_replication
    echo "  Waiting for replication sync..."
    sleep 5
    echo ""

    # ── Step 7: Generate log activity ──
    echo "[7/9] Generating access log activity on supplier2..."
    generate_log_activity
    echo ""

    # ── Step 8: Run healthcheck ──
    echo "[8/9] Capturing healthcheck on supplier2..."
    capture_healthcheck
    echo ""

    # ── Step 9: Package archives ──
    echo "[9/9] Packaging archives..."
    package_sos_report
    extract_supplier1_baseline
    generate_demo_config
    echo ""

    # ── Summary ──
    echo ""
    echo "============================================"
    echo "  Blog Demo Environment Ready"
    echo "============================================"
    echo ""
    echo "Servers:"
    echo "  supplier1           LIVE     ldap://localhost:$S1_LDAP"
    echo "  supplier1-baseline  ARCHIVE  $S1_BASELINE_DIR"
    echo "  supplier2-sos       ARCHIVE  $SOS_DIR"
    echo ""
    echo "Config drift:"
    echo "  ┌───────────────────────┬──────────────────┬─────────────────┐"
    echo "  │        Setting        │ supplier1 (prod) │ supplier2 (SOS) │"
    echo "  ├───────────────────────┼──────────────────┼─────────────────┤"
    echo "  │ passwordStorageScheme │ PBKDF2_SHA256    │ SSHA            │"
    echo "  ├───────────────────────┼──────────────────┼─────────────────┤"
    echo "  │ Audit logging         │ on               │ off             │"
    echo "  ├───────────────────────┼──────────────────┼─────────────────┤"
    echo "  │ Retro Changelog       │ enabled          │ disabled        │"
    echo "  ├───────────────────────┼──────────────────┼─────────────────┤"
    echo "  │ Purge delay           │ 7 days           │ 2 days          │"
    echo "  └───────────────────────┴──────────────────┴─────────────────┘"
    echo ""
    echo "Screenshot 1 — 'What's wrong with this SOS report?'"
    echo "  analyze_archive(server_name='supplier2-sos')"
    echo "  validate_configuration(server_name='supplier2-sos')"
    echo "  parse_access_log(server_name='supplier2-sos')"
    echo ""
    echo "Screenshot 2 — 'Compare SOS against production'"
    echo "  compare_dse_configs(server1='supplier1-baseline', server2='supplier2-sos')"
    echo "  compare_dse_configs(server1='supplier1-baseline', server2='supplier2-sos', section='plugins')"
    echo ""
    echo "To use:"
    echo "  export LDAP_SERVERS_CONFIG=\"$DEMO_SERVERS_JSON\""
    echo "  uv run fastmcp run src/ldap_assistant_mcp/main.py:create_server"
    echo ""
}

remove_all() {
    echo "Removing blog demo environment..."
    echo ""

    remove_ds_container "$S1_NAME"
    remove_ds_container "$S2_NAME"

    if [ -d "$SOS_DIR" ]; then
        rm -rf "$SOS_DIR"
        echo "  Removed $SOS_DIR"
    fi
    if [ -d "$S1_BASELINE_DIR" ]; then
        rm -rf "$S1_BASELINE_DIR"
        echo "  Removed $S1_BASELINE_DIR"
    fi
    if [ -f "$DEMO_SERVERS_JSON" ]; then
        rm -f "$DEMO_SERVERS_JSON"
        echo "  Removed $DEMO_SERVERS_JSON"
    fi
    rm -f /tmp/ds-blog-healthcheck-output.txt

    echo ""
    echo "Cleanup complete."
}

show_status() {
    echo "Blog demo environment status:"
    echo ""

    echo "Containers:"
    for name in "$S1_NAME" "$S2_NAME"; do
        if docker inspect "$name" >/dev/null 2>&1; then
            status=$(docker inspect -f '{{.State.Status}}' "$name")
            echo "  $name: $status"
        else
            echo "  $name: not created"
        fi
    done

    echo ""
    echo "Archives:"
    if [ -d "$SOS_DIR" ]; then
        file_count=$(find "$SOS_DIR" -type f | wc -l | tr -d ' ')
        echo "  SOS report:  $SOS_DIR ($file_count files)"
    else
        echo "  SOS report:  not created"
    fi
    if [ -d "$S1_BASELINE_DIR" ]; then
        echo "  Baseline:    $S1_BASELINE_DIR (exists)"
    else
        echo "  Baseline:    not created"
    fi

    echo ""
    echo "Config:"
    if [ -f "$DEMO_SERVERS_JSON" ]; then
        server_count=$(grep -c '"name"' "$DEMO_SERVERS_JSON" 2>/dev/null || echo "0")
        echo "  $DEMO_SERVERS_JSON ($server_count servers)"
    else
        echo "  demo-servers.json: not created"
    fi
}

# ── Main ───────────────────────────────────────────────────────────

COMMAND="${1:-create}"

case "$COMMAND" in
    create)
        create_all
        ;;
    remove)
        remove_all
        ;;
    status)
        show_status
        ;;
    -h|--help|help)
        print_usage
        ;;
    *)
        echo "Unknown command: $COMMAND"
        print_usage
        exit 1
        ;;
esac
