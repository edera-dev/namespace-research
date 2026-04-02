#!/bin/bash
# nft-stress.sh — nftables stress test from user+net namespace
# This script must be run inside a user+net namespace (via unshare)
set -e

echo "=== nftables Stress Test from User Namespace ==="
echo "Kernel: $(uname -r)"
echo "UID: $(id -u) (should be 0 in user namespace)"
echo ""

echo "=== Phase 1: Rapid table create/delete (200 iterations) ==="
OK=0; FAIL=0
for i in $(seq 1 200); do
  if nft add table inet "stress_$i" 2>/dev/null && \
     nft delete table inet "stress_$i" 2>/dev/null; then
    OK=$((OK+1))
  else
    FAIL=$((FAIL+1))
  fi
done
echo "  Created/deleted: $OK ok, $FAIL failed"

echo ""
echo "=== Phase 2: Chain lifecycle with hooks (100 iterations) ==="
nft add table inet chain_test 2>/dev/null || true
OK=0
for i in $(seq 1 100); do
  hook_idx=$(( (i - 1) % 5 ))
  case $hook_idx in
    0) h=prerouting;;
    1) h=input;;
    2) h=forward;;
    3) h=output;;
    4) h=postrouting;;
  esac
  if nft "add chain inet chain_test ch$i { type filter hook $h priority $i ; }" 2>/dev/null; then
    OK=$((OK+1))
  fi
done
nft delete table inet chain_test 2>/dev/null || true
echo "  Chains created: $OK"

echo ""
echo "=== Phase 3: Set with timeout elements (GC stress) ==="
echo "  Targets CVE-2023-4244 class: GC race conditions"
nft add table inet gc_test 2>/dev/null || true
nft "add set inet gc_test timeout_set { type ipv4_addr; timeout 1s; gc-interval 500ms; }" 2>/dev/null || true
ADDED=0
for i in $(seq 1 300); do
  a=$((i / 256))
  b=$((i % 256))
  if nft "add element inet gc_test timeout_set { $a.$b.0.1 }" 2>/dev/null; then
    ADDED=$((ADDED+1))
  fi
done
echo "  Elements added: $ADDED"
echo "  Waiting 3s for GC to process expired elements..."
sleep 3
echo "  Remaining elements after GC:"
nft list set inet gc_test timeout_set 2>/dev/null | head -5 || true
nft delete table inet gc_test 2>/dev/null || true
echo "  Table deleted (no crash = kernel survived)"

echo ""
echo "=== Phase 4: Verdict maps (CVE-2024-1086 surface) ==="
echo "  Targeting verdict handling code paths"
nft add table inet vmap_test 2>/dev/null || true
nft "add chain inet vmap_test input { type filter hook input priority 0; }" 2>/dev/null || true
nft "add map inet vmap_test port_policy { type inet_service : verdict; }" 2>/dev/null || true
nft "add element inet vmap_test port_policy { 22 : accept, 80 : accept, 443 : accept, 8080 : drop }" 2>/dev/null || true
nft "add rule inet vmap_test input tcp dport vmap @port_policy" 2>/dev/null || true
echo "  Verdict map ruleset:"
nft list table inet vmap_test 2>/dev/null || echo "  (table not created)"
nft delete table inet vmap_test 2>/dev/null || true

echo ""
echo "=== Phase 5: Concurrent namespace nftables + teardown (50 iterations) ==="
echo "  Tests cleanup paths when namespace with nftables is destroyed"
OK=0
for i in $(seq 1 50); do
  if unshare --net /bin/bash -c '
    nft add table inet ns_test 2>/dev/null
    nft "add chain inet ns_test ch { type filter hook input priority 0; }" 2>/dev/null
    nft "add set inet ns_test s { type ipv4_addr; }" 2>/dev/null
    for j in $(seq 1 10); do
      nft "add element inet ns_test s { 10.0.$j.1 }" 2>/dev/null
    done
    # Exit without cleanup: kernel must handle teardown
  ' 2>/dev/null; then
    OK=$((OK+1))
  fi
done
echo "  Namespace lifecycles completed: $OK"
echo "  (Each creates nftables objects then exits, forcing kernel cleanup)"

echo ""
echo "=== Phase 6: Large ruleset creation ==="
echo "  Exercises bulk nftables object allocation"
nft add table inet bulk_test 2>/dev/null || true
nft "add chain inet bulk_test input { type filter hook input priority 0; }" 2>/dev/null || true
RULES=0
for i in $(seq 1 100); do
  a=$((i / 256))
  b=$((i % 256))
  if nft "add rule inet bulk_test input ip saddr $a.$b.0.0/24 drop" 2>/dev/null; then
    RULES=$((RULES+1))
  fi
done
echo "  Rules added: $RULES"
nft list chain inet bulk_test input 2>/dev/null | wc -l
nft flush table inet bulk_test 2>/dev/null || true
nft delete table inet bulk_test 2>/dev/null || true
echo "  Bulk table flushed and deleted"

echo ""
echo "=== RESULTS SUMMARY ==="
echo "All stress tests completed without kernel crash."
echo "Every operation above exercises kernel code that is"
echo "UNREACHABLE without user namespaces. This includes:"
echo "  - nf_tables table/chain/set lifecycle management"
echo "  - Set element garbage collection (timeout-based)"
echo "  - Verdict map processing (linked to CVE-2024-1086)"
echo "  - Namespace teardown cleanup paths"
echo "  - Bulk rule allocation and flush"
echo ""
echo "An unprivileged container process accessed ALL of this"
echo "kernel code solely through user namespace creation."
