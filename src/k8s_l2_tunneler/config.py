"""config.py — constants, frozen dataclasses, and custom exceptions."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum, unique
from pathlib import Path
from typing import Dict, Final, Optional, Union

# ── Pod image ─────────────────────────────────────────────────────────────────

TUNNEL_IMAGE: str = "ubuntu:22.04"

# ── Networking ────────────────────────────────────────────────────────────────

# Default MTU for all tunnel interfaces. Leaves headroom for tunnel overhead
# and CNI overlay encapsulation (VXLAN ~50 B). Exposed as a CLI flag.
DEFAULT_MTU: int = 1370

POD_INTERNAL_PORT: int = 51820
NODEPORT_MIN: int = 32000
NODEPORT_MAX: int = 32767

# WireGuard point-to-point addresses (pod ↔ developer machine).
WG_DEFAULT_SUBNET: str = "192.168.222.0/30"
WG_POD_CLIENT_ID: Final = "1"
WG_DEV_CLIENT_ID: Final = "2"

# ── NAT traversal ─────────────────────────────────────────────────────────────

# UDP port the developer machine listens on to receive the pod's NAT probe.
NAT_HOLE_PUNCH_PORT: int = 4500

# WireGuard listen port on the developer machine in NAT mode.
WG_DEV_LISTEN_PORT: int = 51821

# Seconds to wait for WireGuard handshake to complete after key exchange.
WG_HANDSHAKE_TIMEOUT: int = 30

# ── Timeouts ──────────────────────────────────────────────────────────────────

POD_READY_TIMEOUT: int = 300
LOCAL_TAP_APPEAR_TIMEOUT: int = 15
CLEAN_WAIT_TIMEOUT: int = 120

# ── Local state directory ─────────────────────────────────────────────────────

STATE_DIR: Path = Path.home() / ".k8s-l2-tunneler"

# ── K8s label keys ────────────────────────────────────────────────────────────

LABEL_APP: str = "app"
LABEL_APP_VALUE: str = "k8s-l2-tunneler"
LABEL_OWNER: str = "tunneler-owner"
LABEL_TID: str = "tunneler-tid"
LABEL_MODE: str = "tunneler-mode"
LABEL_ROLE: str = "role"


# ── Exceptions ────────────────────────────────────────────────────────────────


class TunnelerError(Exception):
    """Base error for all k8s-l2-tunneler failures."""


class AlreadyExistsError(TunnelerError):
    """A tunnel for this owner/mode already exists."""


class SetupError(TunnelerError):
    """A setup step failed unrecoverably."""


class NatHolePunchError(TunnelerError):
    """NAT hole punching was attempted but failed or is not feasible."""


class RouteAlreadyInUseError(TunnelerError):
    """A route already exists."""


# ── Tunnel Types ──────────────────────────────────────────────────────────────


@unique
class TunnelType(str, Enum):
    VXLAN_WG = "vxlan-wg"
    SOCAT = "socat"


DEFAULT_TUNNEL_TYPE = TunnelType.VXLAN_WG


# ── Resource IDs ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TunnelIDs:
    """Resource names shared by both cluster and CNI tunnel modes."""

    tid: str
    mode: str  # "cluster" | "cni"
    owner: str
    namespace: str
    tunnel_pod_name: str
    service_name: str
    local_tap_name: str
    node_port: int
    vxlan_id: int  # VXLAN VNI derived from tid; used only in vxlan-wg mode


@dataclass(frozen=True)
class ClusterTunnelIDs(TunnelIDs):
    """Resource names for a cluster-mode tunnel (adds donor pod + NAD fields)."""

    donor_pod_name: str
    nad_name: str
    nad_bridge_name: str
    harvester_cluster_network_name: Optional[str] = None  # None when not Harvester


@dataclass(frozen=True)
class DonorIdentity:
    """Network identity read from a pod interface before it is stripped."""

    pod_ip: str
    pod_mac: str
    iface: str  # interface name the identity was read from
    prefix: int  # subnet prefix length from the original CIDR assignment


# ── Local state ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SocatLocalState:
    """Persisted state for a socat-backed tunnel."""

    tid: str
    local_tap: str
    socat_pid: int

    def to_json(self) -> str:
        return json.dumps(
            {
                "tid": self.tid,
                "local_tap": self.local_tap,
                "socat_pid": self.socat_pid,
                "tunnel_type": TunnelType.SOCAT.value,
            }
        )


@dataclass(frozen=True)
class WgLocalState:
    """Persisted state for a WireGuard/VXLAN-backed tunnel."""

    tid: str
    local_tap: str
    wg_iface: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "tid": self.tid,
                "local_tap": self.local_tap,
                "wg_iface": self.wg_iface,
                "tunnel_type": TunnelType.VXLAN_WG.value,
            }
        )


# Union type used wherever either local state variant is accepted.
LocalState = Union[SocatLocalState, WgLocalState]


def local_state_from_json(raw: str) -> LocalState:
    """Reconstruct a LocalState from its JSON representation."""
    data = json.loads(raw)
    if data.get("tunnel_type") == TunnelType.SOCAT.value:
        return SocatLocalState(
            tid=data["tid"],
            local_tap=data["local_tap"],
            socat_pid=data["socat_pid"],
        )
    return WgLocalState(
        tid=data["tid"],
        local_tap=data["local_tap"],
        wg_iface=data["wg_iface"],
    )


# ── NAT config ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class NatConfig:
    """Fully-resolved NAT traversal parameters.

    Created only when --cluster-behind-nat is set. All fields are concrete
    (no Optional) so callers inside the orchestrator never need to re-check
    whether values were provided.
    """

    dev_ip: str
    nat_ip: str
    wg_listen_port: int = WG_DEV_LISTEN_PORT
    wg_handshake_timeout: int = WG_HANDSHAKE_TIMEOUT


# ── Connect requests ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TunnelRequest:
    """Validated inputs shared by connect-to-cluster and connect-to-cni.

    ``nat=None`` means direct-route mode; a NatConfig value means NAT mode.
    """

    namespace: str
    owner: str
    mtu: int
    local_iface_name: Optional[str]
    tunnel_type: TunnelType
    wg_subnet: str
    tunnel_image: str
    node_selector: Optional[Dict[str, str]]
    nat: Optional[NatConfig] = None


@dataclass(frozen=True)
class ClusterConnectRequest(TunnelRequest):
    """Request to establish a cluster-mode tunnel (tunnel pod + donor pod + NAD)."""


@dataclass(frozen=True)
class CniConnectRequest(TunnelRequest):
    """Request to establish a CNI-mode tunnel (single pod using an existing NAD)."""

    cni_name: str = ""
    cni_ns: str = ""
