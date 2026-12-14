# 08-kubernetes-node — Kubernetes worker node host firewall

Ruleset: [`ruleset.nft`](ruleset.nft) · Design notes: [10.11](../../../docs/10-network-security/10.11-nftables-reference-rulesets.md)

## Threat model
- an exposed kubelet API (10250) or the unauthenticated read-only port (10255);
- etcd exposure on control-plane nodes;
- NodePorts reachable from unintended sources;
- **overlay injection**: a VXLAN or Geneve listener that accepts encapsulated packets from any source lets an attacker inject packets with arbitrary inner pod addresses;
- pod access to the cloud metadata service;
- the node routing non-cluster traffic.

**Not in scope:** pod-to-pod NetworkPolicy, which is the CNI's job.

## Ports (verified 2026-12-10)
| Port/proto | Purpose | Source allowed | Reference |
|---|---|---|---|
| TCP 10250 | kubelet API | node network | kubernetes.io *Ports and Protocols* |
| TCP 10256 | kube-proxy health | LB health checkers, nodes | ibid. |
| TCP+UDP 30000–32767 | NodePort default range | `NODEPORT_SRC*` (narrow it!) | ibid. |
| TCP 6443 | kube-apiserver (control plane, commented) | all clients | ibid. |
| TCP 2379–2380 | etcd client and peer (control plane, commented) | control-plane nodes | ibid. |
| TCP 10257 / 10259 | controller-manager / scheduler | localhost only (default bind) | ibid. |
| UDP 8472 / 6081 | Cilium VXLAN (Linux default port) / Geneve | nodes | Cilium *System Requirements* |
| UDP 51871 | Cilium WireGuard | nodes | ibid. |
| TCP 4240 / 4244 | Cilium health / Hubble server | nodes | ibid. |
| UDP 4789 | Calico or flannel VXLAN (IANA port) | nodes | Calico *Requirements* |
| TCP 179 | BGP (Calico; also kube-router and MetalLB) | nodes | ibid. |
| IP proto 4 | Calico IP-in-IP | nodes | ibid. |
| UDP 51820 / 51821 | Calico WireGuard IPv4 / IPv6 | nodes | ibid. |
| TCP 5473 | Calico Typha | nodes | ibid. |
| IP proto 50 (ESP) | Cilium/Calico IPsec | nodes | Cilium |

## Coexistence
- **kube-proxy** nftables mode (alpha 1.29, beta 1.31, GA 1.33; iptables is still the default) owns `table ip kube-proxy` and `table ip6 kube-proxy`. In iptables mode, kube-proxy, Calico and Cilium write into the iptables-nft tables.
- **This ruleset** recreates only `inet k8s_node_guard`, at priority `filter - 10`. Its drops come first, and its accepts do not override CNI drops.
- **Cilium kube-proxy replacement** (eBPF) DNATs services at tc or XDP *before* netfilter, so some NodePort traffic never reaches these chains. That is expected.

## Variables to adapt
`NODE_NET*`, `CP_NET*`, `LB_NET4`, `POD_NET*`, `SVC_NET*`, `ADMIN*` and `NODEPORT_SRC*`. On control-plane nodes, uncomment the 6443 and etcd lines.

## What each section does
- **`pre_raw`**: **loose** RPF (`fib saddr oif missing drop`). Strict RPF misfires with overlays, ECMP and per-pod veth routes such as Calico's `cali*` and Cilium's `cilium_host`. Loose RPF still drops sources that have no route at all. Host SSH from the admins is protected by SYNPROXY.
- **`input`**: kubelet only from the node network; 10255 is logged and dropped; NodePorts; CNI ports **only from the node network**; pod DNS to node-local caches.
- **`forward`**: `ct status dnat` (services); pods are blocked from IMDS; pod and service CIDRs are accepted in both directions; everything else is dropped, so the node is not a general-purpose router.
- **`output`**: SMTP is rejected, and IMDS is reachable only from UID 0 (kubelet, containerd).

## Test it in a netns lab
`validate.sh` runs the coexistence test: it pre-creates the `ip kube-proxy` and `ip6 kube-proxy` tables and checks that they survive. For a traffic test, use a kind or k3s cluster inside a disposable VM. Do not use kind on the lab host itself, because it changes the host's netfilter state.

## Known limitations
- `NODEPORT_SRC*` defaults to "anywhere". Narrow it to your load balancers.
- Node egress is not allowlisted (see the top-level README, note 3).
- Cloud load balancers that preserve client IPs (`externalTrafficPolicy: Local`) need `NODEPORT_SRC` to cover the client ranges, not just the load balancer.
