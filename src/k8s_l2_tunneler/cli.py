"""cli.py — Click command definitions.

Every command:
  1. Resolves / validates its arguments,
  2. Builds a typed request object (K8sContext, *ConnectRequest, or plain args),
  3. Delegates to TunnelOrchestrator or a net_ops helper.

No Kubernetes or networking logic lives here.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any, Dict, Optional, TypeVar

import click

from k8s_l2_tunneler import net_ops
from k8s_l2_tunneler.config import (
    DEFAULT_MTU,
    DEFAULT_TUNNEL_TYPE,
    TUNNEL_IMAGE,
    WG_DEFAULT_SUBNET,
    WG_DEV_LISTEN_PORT,
    WG_HANDSHAKE_TIMEOUT,
    ClusterConnectRequest,
    CniConnectRequest,
    NatHolePunchError,
    TunnelerError,
    TunnelType,
)
from k8s_l2_tunneler.k8s_ops import K8sContext
from k8s_l2_tunneler.tunnel import TunnelOrchestrator, resolve_nat_config

# ── Shared option groups ──────────────────────────────────────────────────────

_TUNNEL_TYPE_VALUES = [t.value for t in TunnelType]
F = TypeVar("F", bound=Callable[..., Any])


def _add_common_options(fn: F) -> F:
    """Options shared by connect-to-cluster and connect-to-cni."""
    decorators = [
        click.option("--owner", required=True, help="Logical owner tag (used in resource names)."),
        click.option(
            "--namespace",
            default=None,
            show_default=True,
            help="Kubernetes namespace (defaults to --owner value).",
        ),
        click.option(
            "--mtu",
            default=DEFAULT_MTU,
            show_default=True,
            type=int,
            help="MTU for tunnel interfaces (pod and local TAP).",
        ),
        click.option(
            "--tunnel-type",
            default=DEFAULT_TUNNEL_TYPE.value,
            show_default=True,
            type=click.Choice(_TUNNEL_TYPE_VALUES),
            help=(
                "Transport backend: 'socat' uses UDP TAP (simpler, higher overhead); "
                "'vxlan-wg' uses WireGuard + VXLAN (encrypted, lower overhead)."
            ),
        ),
        click.option(
            "--wg-subnet",
            default=WG_DEFAULT_SUBNET,
            show_default=True,
            help="WireGuard point-to-point subnet (vxlan-wg only).",
        ),
        click.option(
            "--tunnel-image",
            default=TUNNEL_IMAGE,
            show_default=True,
            help="Container image used for tunnel and donor pods.",
        ),
        click.option(
            "--local-iface-name",
            default=None,
            help="Override the local TAP interface name (default: tap-<tid>).",
        ),
        click.option(
            "--node-selector",
            "node_selector",
            multiple=True,
            metavar="KEY=VALUE",
            help=(
                "Pin the tunnel pod to nodes matching this label "
                "(may be repeated, e.g. --node-selector kubernetes.io/os=linux)."
            ),
        ),
    ]
    for d in reversed(decorators):
        fn = d(fn)
    return fn


def _add_nat_options(fn: F) -> F:
    """Options for NAT traversal mode (--cluster-behind-nat)."""
    decorators = [
        click.option(
            "--cluster-behind-nat",
            is_flag=True,
            default=False,
            help=(
                "Enable NAT traversal mode. Use when the cluster's node ports are not "
                "directly routable from the developer machine (e.g. a home lab behind a router)."
            ),
        ),
        click.option(
            "--nat-ip",
            default=None,
            help=(
                "Public IP of the NAT gateway (auto-detected from kubeconfig when omitted). "
                "Only used with --cluster-behind-nat."
            ),
        ),
        click.option(
            "--dev-ip",
            default=None,
            help=(
                "Developer machine's outbound IP toward the cluster "
                "(auto-detected via routing table when omitted). "
                "Only used with --cluster-behind-nat."
            ),
        ),
    ]
    for d in reversed(decorators):
        fn = d(fn)
    return fn


def _add_wg_options(fn: F) -> F:
    """WireGuard-specific options. Only relevant when --tunnel-type=vxlan-wg."""
    decorators = [
        click.option(
            "--wg-listen-port",
            default=WG_DEV_LISTEN_PORT,
            show_default=True,
            type=int,
            help=(
                "UDP port WireGuard listens on locally (vxlan-wg only). "
                "Must be reachable from the cluster in NAT mode."
            ),
        ),
        click.option(
            "--wg-handshake-timeout",
            default=WG_HANDSHAKE_TIMEOUT,
            show_default=True,
            type=int,
            help=(
                "Seconds to wait for WireGuard handshake to complete in NAT mode (vxlan-wg only)."
            ),
        ),
    ]
    for d in reversed(decorators):
        fn = d(fn)
    return fn


# ── Node-selector helper ──────────────────────────────────────────────────────


def _parse_node_selector(node_selector: tuple) -> Optional[Dict[str, str]]:
    if not node_selector:
        return None
    result: Dict[str, str] = {}
    for item in node_selector:
        if "=" not in item:
            raise click.UsageError(f"--node-selector must be in KEY=VALUE format, got: {item!r}")
        k, v = item.split("=", 1)
        result[k] = v
    return result


# ── NAT pre-check ─────────────────────────────────────────────────────────────


def _nat_pre_check(tunnel_type: str, wg_listen_port: int) -> None:
    """Print an informational banner so the user can verify firewall settings."""
    print(
        "\n"
        "  ┌──────────────────────────────────────────────────────────────────┐\n"
        "  │  NAT TRAVERSAL MODE                                              │\n"
        "  │                                                                  │\n"
        "  │  The cluster nodes are not directly routable from this machine.  │\n"
        "  │  k8s-l2-tunneler will attempt UDP hole punching to establish     │\n"
        "  │  connectivity through the NAT.                                   │\n"
        "  └──────────────────────────────────────────────────────────────────┘\n"
    )
    if tunnel_type == TunnelType.VXLAN_WG.value:
        print(
            f"  Ensure UDP port {wg_listen_port} is OPEN on your local firewall.\n"
            f"  Suggestion: sudo ufw allow {wg_listen_port}/udp\n"
        )
    else:
        print(
            "  Ensure UDP port 4500 is OPEN on your local firewall.\n"
            "  Suggestion: sudo ufw allow 4500/udp\n"
        )


# ── CLI group ─────────────────────────────────────────────────────────────────


@click.group()
def cli() -> None:
    """k8s-l2-tunneler — Layer-2 TAP tunnel into a Kubernetes pod network."""


# ── connect-to-cluster ────────────────────────────────────────────────────────


@cli.command("connect-to-cluster")
@_add_common_options
@_add_nat_options
@_add_wg_options
def connect_to_cluster(
    owner: str,
    namespace: Optional[str],
    mtu: int,
    tunnel_type: str,
    wg_subnet: str,
    tunnel_image: str,
    local_iface_name: Optional[str],
    node_selector: tuple,
    cluster_behind_nat: bool,
    nat_ip: Optional[str],
    dev_ip: Optional[str],
    wg_listen_port: int,
    wg_handshake_timeout: int,
) -> None:
    """Tunnel into the cluster's pod network via a donor pod + new bridge NAD.

    Creates: tunnel pod, donor pod, NAD, and a NodePort service, all tagged
    with --owner so 'clean' can remove them in one shot.
    """
    ns = namespace or owner

    if cluster_behind_nat:
        _nat_pre_check(tunnel_type, wg_listen_port)

    try:
        ctx = K8sContext.connect()
        nat = resolve_nat_config(
            cluster_behind_nat, nat_ip, dev_ip, wg_listen_port, wg_handshake_timeout
        )
        req = ClusterConnectRequest(
            namespace=ns,
            owner=owner,
            mtu=mtu,
            local_iface_name=local_iface_name,
            tunnel_type=TunnelType(tunnel_type),
            wg_subnet=wg_subnet,
            tunnel_image=tunnel_image,
            node_selector=_parse_node_selector(node_selector),
            nat=nat,
        )
        TunnelOrchestrator(ctx).connect_cluster(req)
    except NatHolePunchError as exc:
        print(f"\n[error] NAT traversal failed:\n{exc}", file=sys.stderr)
        sys.exit(1)
    except TunnelerError as exc:
        print(f"\n[error] {exc}", file=sys.stderr)
        sys.exit(1)


# ── connect-to-cni ────────────────────────────────────────────────────────────


@cli.command("connect-to-cni")
@_add_common_options
@_add_nat_options
@_add_wg_options
@click.option(
    "--existing-cni-name",
    required=True,
    help="Name of the existing NetworkAttachmentDefinition to attach the tunnel pod to.",
)
@click.option(
    "--existing-cni-namespace",
    required=True,
    help="Namespace of the existing NetworkAttachmentDefinition.",
)
def connect_to_cni(
    owner: str,
    namespace: Optional[str],
    mtu: int,
    tunnel_type: str,
    wg_subnet: str,
    tunnel_image: str,
    local_iface_name: Optional[str],
    node_selector: tuple,
    cluster_behind_nat: bool,
    nat_ip: Optional[str],
    dev_ip: Optional[str],
    wg_listen_port: int,
    wg_handshake_timeout: int,
    existing_cni_name: str,
    existing_cni_namespace: str,
) -> None:
    """Tunnel into a CNI network via an existing NetworkAttachmentDefinition.

    Creates: single tunnel pod and a NodePort service. Does NOT create a NAD —
    the existing NAD (--existing-cni-name in --existing-cni-namespace) must
    already exist in the cluster.
    """
    ns = namespace or owner

    if cluster_behind_nat:
        _nat_pre_check(tunnel_type, wg_listen_port)

    try:
        ctx = K8sContext.connect()
        nat = resolve_nat_config(
            cluster_behind_nat, nat_ip, dev_ip, wg_listen_port, wg_handshake_timeout
        )
        req = CniConnectRequest(
            namespace=ns,
            owner=owner,
            mtu=mtu,
            local_iface_name=local_iface_name,
            tunnel_type=TunnelType(tunnel_type),
            wg_subnet=wg_subnet,
            tunnel_image=tunnel_image,
            node_selector=_parse_node_selector(node_selector),
            nat=nat,
            cni_name=existing_cni_name,
            cni_ns=existing_cni_namespace,
        )
        TunnelOrchestrator(ctx).connect_cni(req)
    except NatHolePunchError as exc:
        print(f"\n[error] NAT traversal failed:\n{exc}", file=sys.stderr)
        sys.exit(1)
    except TunnelerError as exc:
        print(f"\n[error] {exc}", file=sys.stderr)
        sys.exit(1)


# ── clean ─────────────────────────────────────────────────────────────────────


@cli.command("clean")
@click.option("--owner", required=True, help="Owner tag whose resources should be removed.")
def clean(owner: str) -> None:
    """Remove all k8s resources and local state for the given owner.

    Removes: pods, services, NADs, and (on Harvester) ClusterNetworks.
    Also stops any local socat processes and removes local TAP interfaces.
    """
    try:
        ctx = K8sContext.connect()
        TunnelOrchestrator(ctx).clean(owner)
    except TunnelerError as exc:
        print(f"\n[error] {exc}", file=sys.stderr)
        sys.exit(1)


# ── dev-tools ─────────────────────────────────────────────────────────────────


@cli.command("list-tunnels")
def list_tunnels() -> None:
    """List locally persisted tunnel state files."""
    states = net_ops.list_states()
    if not states:
        print("No active tunnels found in local state.")
        return
    for state in states:
        print(
            f"  tid={state.tid}  tap={state.local_tap}  "
            + (
                f"socat_pid={state.socat_pid}"
                if hasattr(state, "socat_pid")
                else f"wg_iface={state.wg_iface}"
            )
        )
