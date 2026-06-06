"""tunnel.py — tunnel lifecycle orchestration.

``TunnelOrchestrator`` is the single entry point for all tunnel operations.
Construct it with a ``K8sContext`` (obtained from ``K8sContext.connect()``)
and call ``connect_cluster``, ``connect_cni``, or ``clean``.

Each connect method builds a cleanup stack that is unwound LIFO on any
exception, leaving no orphaned Kubernetes resources.

NAT traversal
─────────────
When ``TunnelRequest.nat`` is set, both connect methods perform UDP NAT hole
punching instead of connecting directly to the NodePort:

  socat mode  — developer starts a UDP socat server on NAT_HOLE_PUNCH_PORT;
                pod reads /tmp/dev_endpoint and connects outbound, punching
                the NAT.

  vxlan-wg mode — developer's WG listens; pod's WG is told to initiate TO the
                  developer's IP:port; the resulting outbound handshake punches
                  the NAT hole; developer's WG learns the pod endpoint from the
                  first authenticated packet it receives.

If the NAT is symmetric or the pod cannot reach the developer's IP, a
NatHolePunchError is raised with a descriptive message.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Dict, List, Optional

from kubernetes import client as k8s_client

from k8s_l2_tunneler import k8s_ops, net_ops
from k8s_l2_tunneler.config import (
    LABEL_TID,
    NAT_HOLE_PUNCH_PORT,
    POD_INTERNAL_PORT,
    WG_DEV_LISTEN_PORT,
    WG_HANDSHAKE_TIMEOUT,
    AlreadyExistsError,
    ClusterConnectRequest,
    ClusterTunnelIDs,
    CniConnectRequest,
    DonorIdentity,
    NatConfig,
    NatHolePunchError,
    SetupError,
    SocatLocalState,
    TunnelIDs,
    TunnelRequest,
    TunnelType,
    WgLocalState,
)
from k8s_l2_tunneler.k8s_ops import K8sContext
from k8s_l2_tunneler.naming import derive_cluster_ids, derive_cni_ids
from k8s_l2_tunneler.scripts import (
    build_donor_script,
    build_tunnel_cluster_script,
    build_tunnel_cluster_script_nat,
    build_tunnel_cluster_script_wg,
    build_tunnel_cni_script,
    build_tunnel_cni_script_nat,
    build_tunnel_cni_script_wg,
)


class TunnelOrchestrator:
    """Stateless orchestrator for tunnel lifecycle operations.

    All methods use ``self._ctx`` for Kubernetes API access and detected
    cluster properties. Construct via ``TunnelOrchestrator(K8sContext.connect())``.
    """

    def __init__(self, ctx: K8sContext) -> None:
        self._ctx = ctx

    # ── connect-to-cluster ────────────────────────────────────────────────────

    def connect_cluster(self, req: ClusterConnectRequest) -> None:
        """Create tunnel pod + donor pod + NAD. Steal donor's default-iface identity."""
        ids = derive_cluster_ids(req.namespace, req.owner, req.local_iface_name)

        if k8s_ops.cluster_tunnel_exists(self._ctx.v1, req.owner):
            raise AlreadyExistsError(
                f"A cluster tunnel for owner {req.owner!r} already exists. Run 'clean' first."
            )

        nat_tag = " [NAT mode]" if req.nat else ""
        print(
            f"[cluster] owner={req.owner} namespace={req.namespace} cni={self._ctx.cni} "
            f"harvester={self._ctx.is_harvester} tunnel={req.tunnel_type} mtu={req.mtu}{nat_tag}"
        )
        if req.nat:
            print(f"  [NAT] NAT public IP : {req.nat.nat_ip}")
            print(f"  [NAT] Developer IP  : {req.nat.dev_ip}")

        cleanup: List[Callable[[], None]] = []
        success = False
        try:
            print("[1/10] Namespace...")
            k8s_ops.ensure_namespace(self._ctx.v1, req.namespace)

            if self._ctx.is_harvester:
                print("[2/10] Harvester ClusterNetwork...")
                k8s_ops.create_harvester_cluster_network(self._ctx.custom, ids)
                cleanup.append(
                    lambda: k8s_ops.delete_harvester_cluster_network(self._ctx.custom, ids)
                )
            else:
                print("[2/10] (skipping Harvester ClusterNetwork)")

            print("[3/10] NAD...")
            k8s_ops.create_nad(self._ctx.custom, ids, req.mtu)
            cleanup.append(lambda: k8s_ops.delete_nad(self._ctx.custom, ids))

            print("[4/10] Tunnel pod...")
            tunnel_script = _build_cluster_script(req, ids)
            k8s_ops.create_tunnel_pod_cluster(
                self._ctx.v1,
                ids,
                script=tunnel_script,
                tunnel_image=req.tunnel_image,
                node_selector=req.node_selector,
                use_tun_device=(req.tunnel_type == TunnelType.SOCAT),
            )
            cleanup.append(
                lambda: k8s_ops.delete_pod(self._ctx.v1, req.namespace, ids.tunnel_pod_name)
            )

            print("[5/10] Waiting for tunnel pod scheduling...")
            node_name = k8s_ops.wait_for_pod_scheduled(
                self._ctx.v1, req.namespace, ids.tunnel_pod_name
            )

            print(f"[6/10] Donor pod → node {node_name}...")
            donor_script = build_donor_script(mtu=req.mtu)
            k8s_ops.create_donor_pod(
                self._ctx.v1, ids, donor_script, node_name, req.tunnel_image
            )
            cleanup.append(
                lambda: k8s_ops.delete_pod(self._ctx.v1, req.namespace, ids.donor_pod_name)
            )

            print("[7/10] Service...")
            k8s_ops.create_service(
                self._ctx.v1,
                ids,
                use_local_traffic_policy=(req.tunnel_type == TunnelType.VXLAN_WG),
            )
            cleanup.append(
                lambda: k8s_ops.delete_service(self._ctx.v1, req.namespace, ids.service_name)
            )

            print("[8/10] Waiting for pods ready...")
            node_ip = k8s_ops.wait_for_pod_ready(
                self._ctx.v1, req.namespace, ids.donor_pod_name
            )

            print("[9/10] Reading donor identity...")
            donor_iface = k8s_ops.discover_donor_iface(
                self._ctx.v1, req.namespace, ids.donor_pod_name
            )
            identity = k8s_ops.read_pod_identity(
                self._ctx.v1, req.namespace, ids.donor_pod_name, donor_iface
            )
            print(f"      ip={identity.pod_ip} mac={identity.pod_mac} iface={identity.iface}")

            k8s_ops.signal_proceed(self._ctx.v1, req.namespace, ids.donor_pod_name)
            k8s_ops.wait_for_done(self._ctx.v1, req.namespace, ids.donor_pod_name)

            self._establish_endpoint(req, ids, identity, node_ip, "[10/10]", cleanup)
            success = True

        finally:
            if not success:
                _run_cleanup(cleanup)

        display_ip = req.nat.nat_ip if req.nat else node_ip
        _print_success_cluster(
            ids, identity, display_ip, self._ctx.is_calico, req.mtu, req.tunnel_type, req.nat
        )

    # ── connect-to-cni ────────────────────────────────────────────────────────

    def connect_cni(self, req: CniConnectRequest) -> None:
        """Single tunnel pod annotated with an existing CNI NAD. No donor pod needed."""
        ids = derive_cni_ids(req.namespace, req.owner, req.cni_name, req.cni_ns, req.local_iface_name)

        if k8s_ops.cni_tunnel_exists(self._ctx.v1, ids):
            raise AlreadyExistsError(
                f"CNI tunnel for owner={req.owner!r} cni={req.cni_name!r} already exists. "
                "Run 'clean' first."
            )

        nat_tag = " [NAT mode]" if req.nat else ""
        print(
            f"[cni] owner={req.owner} namespace={req.namespace} cni-nad={req.cni_name} "
            f"cni-namespace={req.cni_ns} detected-cni={self._ctx.cni} "
            f"tunnel={req.tunnel_type} mtu={req.mtu}{nat_tag}"
        )
        if req.nat:
            print(f"  [NAT] NAT public IP : {req.nat.nat_ip}")
            print(f"  [NAT] Developer IP  : {req.nat.dev_ip}")

        cleanup: List[Callable[[], None]] = []
        success = False
        try:
            print("[1/6] Namespace...")
            k8s_ops.ensure_namespace(self._ctx.v1, req.namespace)

            print("[2/6] Tunnel pod...")
            tunnel_script = _build_cni_script(req, ids)
            k8s_ops.create_tunnel_pod_cni(
                self._ctx.v1,
                ids,
                script=tunnel_script,
                existing_cni_nad=req.cni_name,
                existing_cni_ns=req.cni_ns,
                tunnel_image=req.tunnel_image,
                node_selector=req.node_selector,
                use_tun_device=(req.tunnel_type == TunnelType.SOCAT),
            )
            cleanup.append(
                lambda: k8s_ops.delete_pod(self._ctx.v1, req.namespace, ids.tunnel_pod_name)
            )

            print("[3/6] Service...")
            k8s_ops.create_service(
                self._ctx.v1,
                ids,
                use_local_traffic_policy=(req.tunnel_type == TunnelType.VXLAN_WG),
            )
            cleanup.append(
                lambda: k8s_ops.delete_service(self._ctx.v1, req.namespace, ids.service_name)
            )

            print("[4/6] Waiting for tunnel pod ready...")
            node_ip = k8s_ops.wait_for_pod_ready(
                self._ctx.v1, req.namespace, ids.tunnel_pod_name
            )

            print("[5/6] Reading net1 identity...")
            identity = k8s_ops.read_pod_identity(
                self._ctx.v1, req.namespace, ids.tunnel_pod_name, "net1"
            )
            print(f"      ip={identity.pod_ip} mac={identity.pod_mac}")

            k8s_ops.signal_proceed(self._ctx.v1, req.namespace, ids.tunnel_pod_name)
            # TODO: Calling wait_for_done on the tunnel pod hangs forever on using wireguard because:
            # `[pod] Waiting for orchestrator to write the developer public key` -
            # the key is never written because the client writes it later on during this function.
            # Not calling it is a race.
            # k8s_ops.wait_for_done(self._ctx.v1, req.namespace, ids.tunnel_pod_name)

            self._establish_endpoint(req, ids, identity, node_ip, "[6/6]", cleanup)
            success = True

        finally:
            if not success:
                _run_cleanup(cleanup)

        display_ip = req.nat.nat_ip if req.nat else node_ip
        _print_success_cni(
            ids, identity, display_ip, self._ctx.is_calico, req.mtu,
            req.cni_name, req.tunnel_type, req.nat
        )

    # ── clean ─────────────────────────────────────────────────────────────────

    def clean(self, owner: str) -> None:
        """Remove all k8s resources for an owner, then clean up local state.

        Harvester ClusterNetworks are detected automatically — no flag required.
        Waits until all resources are confirmed gone before reporting success.
        """
        # ── Collect TIDs from k8s pods so we can clean local state ───────────
        pods = k8s_ops.list_pods_by_owner(self._ctx.v1, owner)
        tids = {
            pod.metadata.labels.get(LABEL_TID)
            for pod in pods
            if pod.metadata and pod.metadata.labels
        }
        tids.discard(None)

        # ── Stop local tunnel processes + remove local interfaces ─────────────
        for tid in tids:
            state = net_ops.load_state(tid)
            if state:
                if isinstance(state, SocatLocalState):
                    net_ops.stop_socat(state.socat_pid)
                    net_ops.remove_tap(state.local_tap)
                elif isinstance(state, WgLocalState):
                    net_ops.stop_wg_vxlan(state.wg_iface, state.local_tap)
                else:
                    net_ops.remove_tap(state.local_tap)
                net_ops.remove_state(state.tid)

        # ── Delete k8s pods ───────────────────────────────────────────────────
        for pod in pods:
            if pod.metadata and pod.metadata.name and pod.metadata.namespace:
                k8s_ops.delete_pod(self._ctx.v1, pod.metadata.namespace, pod.metadata.name)

        # ── Delete services ───────────────────────────────────────────────────
        for svc in k8s_ops.list_services_by_owner(self._ctx.v1, owner):
            if svc.metadata and svc.metadata.name and svc.metadata.namespace:
                k8s_ops.delete_service(self._ctx.v1, svc.metadata.namespace, svc.metadata.name)

        # ── Delete NADs ───────────────────────────────────────────────────────
        for nad in k8s_ops.list_nads_by_owner(self._ctx.custom, owner):
            meta = nad.get("metadata", {})
            name, ns = meta.get("name"), meta.get("namespace")
            if name and ns:
                k8s_ops.delete_nad_by_name(self._ctx.custom, ns, name)

        # ── Delete Harvester ClusterNetworks ──────────────────────────────────
        if self._ctx.is_harvester:
            # Harvester ClusterNetworks has a strict webhook that forces the NAD deletion
            # before the ClusterNetwork deletion.
            print(
                "Detected Harvester, waiting for NADs to be deleted before deleting ClusterNetworks..."
            )
            k8s_ops.wait_for_nad_gone(self._ctx.custom, owner)
            for cn in k8s_ops.list_cluster_networks_by_owner(self._ctx.custom, owner):
                name = cn.get("metadata", {}).get("name")
                if name:
                    k8s_ops.delete_cluster_network_by_name(self._ctx.custom, name)

        print("Waiting for resources to be deleted...")
        k8s_ops.wait_for_owner_resources_gone(
            self._ctx.v1, self._ctx.custom, owner, self._ctx.is_harvester
        )
        print(f"✅  Cleaned all resources for owner={owner!r}.")

    # ── shared endpoint setup ─────────────────────────────────────────────────

    def _establish_endpoint(
        self,
        req: TunnelRequest,
        ids: TunnelIDs,
        identity: DonorIdentity,
        node_ip: str,
        step_label: str,
        cleanup: List[Callable[[], None]],
    ) -> None:
        """Configure the local tunnel endpoint (socat or WireGuard, direct or NAT).

        Shared by connect_cluster and connect_cni. Appends the teardown callback
        to ``cleanup``, waits for the TAP to appear, configures it, and persists
        local state.
        """
        nat = req.nat

        if req.tunnel_type == TunnelType.SOCAT:
            if nat is not None:
                if not nat.dev_ip:
                    raise SetupError("dev_ip is required in NAT mode")
                print(f"{step_label} NAT socat setup (pod connects outbound to developer)...")
                # Must ensure the tunnel pod container is running (phase=Running)
                # before exec-ing dev_endpoint into it.  We cannot call
                # wait_for_pod_ready here because /tmp/ready is set only AFTER
                # the pod receives dev_endpoint — calling it would deadlock.
                k8s_ops.wait_for_pod_running(self._ctx.v1, req.namespace, ids.tunnel_pod_name)
                socat_pid = _setup_socat_nat(self._ctx.v1, ids, req.namespace, nat.dev_ip)
            else:
                print(f"{step_label} Starting local socat + TAP...")
                socat_pid = net_ops.start_socat(ids, node_ip)

            cleanup.append(lambda: net_ops.stop_socat(socat_pid))
            net_ops.wait_for_tap(ids.local_tap_name)
            net_ops.configure_tap(
                ids.local_tap_name, identity, is_calico=self._ctx.is_calico, mtu=req.mtu
            )
            garp_mac = (
                identity.pod_mac
                if not self._ctx.is_calico
                else net_ops.get_tap_mac(ids.local_tap_name)
            )
            net_ops.send_gratuitous_arp(ids.local_tap_name, identity.pod_ip, garp_mac)
            net_ops.save_state(
                SocatLocalState(
                    tid=ids.tid,
                    local_tap=ids.local_tap_name,
                    socat_pid=socat_pid,
                )
            )

        else:  # VXLAN_WG
            if nat is not None:
                if not nat.dev_ip:
                    raise SetupError("dev_ip is required in NAT mode")
                print(f"{step_label} WireGuard NAT key exchange + VXLAN setup...")
                wg_iface = _setup_wg_nat(
                    self._ctx.v1,
                    ids,
                    req.namespace,
                    nat.dev_ip,
                    req.wg_subnet,
                    nat.wg_listen_port,
                    nat.wg_handshake_timeout,
                )
            else:
                print(f"{step_label} WireGuard key exchange + VXLAN setup...")
                dev_priv, dev_pub = net_ops.generate_wg_keypair()
                pod_pub = k8s_ops.read_wg_pubkey(
                    self._ctx.v1, req.namespace, ids.tunnel_pod_name
                )
                k8s_ops.write_dev_pubkey(
                    self._ctx.v1, req.namespace, ids.tunnel_pod_name, dev_pub
                )
                wg_iface = net_ops.start_wg_vxlan(ids, node_ip, pod_pub, dev_priv, req.wg_subnet)

            cleanup.append(lambda: net_ops.stop_wg_vxlan(wg_iface, ids.local_tap_name))
            net_ops.wait_for_tap(ids.local_tap_name)
            net_ops.configure_tap(
                ids.local_tap_name, identity, is_calico=self._ctx.is_calico, mtu=req.mtu
            )
            garp_mac = (
                identity.pod_mac
                if not self._ctx.is_calico
                else net_ops.get_tap_mac(ids.local_tap_name)
            )
            net_ops.send_gratuitous_arp(ids.local_tap_name, identity.pod_ip, garp_mac)
            net_ops.save_state(
                WgLocalState(
                    tid=ids.tid,
                    local_tap=ids.local_tap_name,
                    wg_iface=wg_iface,
                )
            )


# ── Script selection ──────────────────────────────────────────────────────────


def _build_cluster_script(req: TunnelRequest, ids: ClusterTunnelIDs) -> str:
    """Select and build the tunnel pod init script for cluster mode."""
    if req.tunnel_type == TunnelType.SOCAT:
        return (
            build_tunnel_cluster_script_nat(mtu=req.mtu)
            if req.nat
            else build_tunnel_cluster_script(port=POD_INTERNAL_PORT, mtu=req.mtu)
        )
    return build_tunnel_cluster_script_wg(
        port=POD_INTERNAL_PORT,
        mtu=req.mtu,
        vxlan_id=ids.vxlan_id,
        wg_subnet=req.wg_subnet,
    )


def _build_cni_script(req: TunnelRequest, ids: TunnelIDs) -> str:
    """Select and build the tunnel pod init script for CNI mode."""
    if req.tunnel_type == TunnelType.SOCAT:
        return (
            build_tunnel_cni_script_nat(mtu=req.mtu)
            if req.nat
            else build_tunnel_cni_script(port=POD_INTERNAL_PORT, mtu=req.mtu)
        )
    return build_tunnel_cni_script_wg(
        port=POD_INTERNAL_PORT,
        mtu=req.mtu,
        vxlan_id=ids.vxlan_id,
        wg_subnet=req.wg_subnet,
    )


# ── NAT helpers ───────────────────────────────────────────────────────────────


def resolve_nat_config(
    behind_nat: bool,
    nat_ip: Optional[str],
    dev_ip: Optional[str],
    wg_listen_port: int,
    wg_handshake_timeout: int,
) -> Optional[NatConfig]:
    """Resolve raw CLI NAT arguments into a NatConfig, or return None for direct mode.

    Raises NatHolePunchError if auto-detection fails and the required value
    was not provided explicitly.
    """
    if not behind_nat:
        return None
    resolved_nat_ip = _resolve_nat_ip(nat_ip)
    resolved_dev_ip = _resolve_dev_ip(dev_ip, resolved_nat_ip)
    return NatConfig(
        dev_ip=resolved_dev_ip,
        nat_ip=resolved_nat_ip,
        wg_listen_port=wg_listen_port,
        wg_handshake_timeout=wg_handshake_timeout,
    )


def _resolve_nat_ip(nat_ip: Optional[str]) -> str:
    if nat_ip:
        return nat_ip
    detected = k8s_ops.get_nat_ip_from_config()
    if not detected:
        raise NatHolePunchError(
            "Cannot auto-detect NAT public IP from kubeconfig.\n"
            "Pass --nat-ip <PUBLIC_IP> explicitly."
        )
    return detected


def _resolve_dev_ip(dev_ip: Optional[str], nat_ip: str) -> str:
    if dev_ip:
        return dev_ip
    try:
        return net_ops.get_local_ip_toward(nat_ip)
    except Exception as exc:
        raise NatHolePunchError(
            f"Cannot auto-detect developer machine IP (tried routing toward {nat_ip}): {exc}\n"
            "Pass --dev-ip <YOUR_IP> explicitly."
        ) from exc


def _setup_socat_nat(
    v1: k8s_client.CoreV1Api,
    ids: TunnelIDs,
    namespace: str,
    dev_ip: str,
) -> int:
    """Set up socat for NAT-traversal mode. Returns the socat PID.

    Protocol
    ────────
    The developer machine acts as the UDP *server*; the pod acts as the UDP
    *client*.  This flips the normal socat model and is the key to avoiding
    both the NodePort direct-route requirement and the port-reuse conflict that
    would occur if we tried to send a probe from the pod's already-bound
    socat port (51820).

    1. Start developer socat listener on NAT_HOLE_PUNCH_PORT (4500) FIRST —
       before writing the endpoint to the pod — so it is ready to accept the
       pod's first packet.
    2. Write /tmp/dev_endpoint to the pod (dev_ip:NAT_HOLE_PUNCH_PORT).
    3. Pod reads the endpoint, starts socat outbound to dev_ip:4500.
    4. The outbound connection punches the cluster NAT.
    5. Developer socat receives the pod's first packet; the tunnel flows.
    6. wait_for_tap() called by the caller detects the TAP creation.
    """
    print(
        f"  [NAT] Starting developer socat listener on UDP {NAT_HOLE_PUNCH_PORT}. "
        "Ensure this port is open in your local firewall."
    )
    socat_pid = net_ops.start_socat_nat_listener(ids, NAT_HOLE_PUNCH_PORT)

    print(f"  [NAT] Writing dev endpoint ({dev_ip}:{NAT_HOLE_PUNCH_PORT}) to pod...")
    k8s_ops.write_dev_endpoint(v1, namespace, ids.tunnel_pod_name, dev_ip, NAT_HOLE_PUNCH_PORT)

    return socat_pid


def _setup_wg_nat(
    v1: k8s_client.CoreV1Api,
    ids: TunnelIDs,
    namespace: str,
    dev_ip: str,
    wg_subnet: str,
    wg_listen_port: int = WG_DEV_LISTEN_PORT,
    wg_handshake_timeout: int = WG_HANDSHAKE_TIMEOUT,
) -> str:
    """Set up WireGuard for NAT-traversal mode. Returns the WG interface name.

    Protocol
    ────────
    1. Developer generates a WG keypair and creates a WG interface that
       LISTENS on wg_listen_port (no peer endpoint configured yet).
    2. Developer writes its public key to the pod (existing mechanism).
    3. Developer also writes dev_ip:wg_listen_port to /tmp/dev_endpoint.
    4. Pod's WG reads dev_endpoint and configures the peer WITH that endpoint,
       then sends a WG handshake initiation to dev_ip:wg_listen_port.
    5. The cluster NAT creates a binding: NAT_IP:X → pod:POD_INTERNAL_PORT.
    6. Developer's WG receives and authenticates the handshake via the known
       pod public key; it learns the peer endpoint from the source address.
    7. Developer's persistent-keepalive=25 keeps the NAT hole alive.
    8. wait_for_wg_handshake() blocks until WG reports a completed handshake.
    """
    dev_priv, dev_pub = net_ops.generate_wg_keypair()

    # Read pod pubkey first (pod writes it synchronously during init).
    pod_pub = k8s_ops.read_wg_pubkey(v1, namespace, ids.tunnel_pod_name)

    # Create developer WG interface — listening, no endpoint for the pod peer.
    wg_iface = net_ops.start_wg_vxlan_nat(
        ids,
        pod_wg_pubkey=pod_pub,
        dev_wg_privkey=dev_priv,
        wg_subnet=wg_subnet,
        dev_wg_listen_port=wg_listen_port,
    )

    # Tell the pod who to connect to.
    k8s_ops.write_dev_pubkey(v1, namespace, ids.tunnel_pod_name, dev_pub)
    k8s_ops.write_dev_endpoint(v1, namespace, ids.tunnel_pod_name, dev_ip, wg_listen_port)

    # Block until the pod's WG handshake reaches the developer.
    net_ops.wait_for_wg_handshake(
        wg_iface, timeout=wg_handshake_timeout, wg_listen_port=wg_listen_port
    )

    return wg_iface


# ── Generic helpers ───────────────────────────────────────────────────────────


def _run_cleanup(stack: List[Callable[[], None]]) -> None:
    for fn in reversed(stack):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] cleanup step failed: {exc}")


def _print_success_cluster(
    ids: ClusterTunnelIDs,
    identity: DonorIdentity,
    display_ip: str,
    is_calico: bool,
    mtu: int,
    tunnel_type: TunnelType,
    nat: Optional[NatConfig],
) -> None:
    mac_note = "own random MAC (Calico)" if is_calico else identity.pod_mac
    nat_note = f"   NAT  hole-punched via {display_ip} (UDP)\n" if nat else ""
    print(
        f"\n✅  Cluster tunnel ready ({tunnel_type}"
        + (" + NAT traversal" if nat else "")
        + ").\n"
        f"   TAP  {ids.local_tap_name}  {identity.pod_ip}/{identity.prefix}\n"
        f"   MAC  {mac_note}\n"
        f"{nat_note}"
        f"   MTU  {mtu}\n"
        f"\n   ping {identity.pod_ip}\n"
        f"   k8s-l2-tunneler clean --owner {ids.owner}  (to tear down)\n"
    )


def _print_success_cni(
    ids: TunnelIDs,
    identity: DonorIdentity,
    display_ip: str,
    is_calico: bool,
    mtu: int,
    cni_name: str,
    tunnel_type: TunnelType,
    nat: Optional[NatConfig],
) -> None:
    mac_note = "own random MAC (Calico)" if is_calico else identity.pod_mac
    nat_note = f"   NAT  hole-punched via {display_ip} (UDP)\n" if nat else ""
    print(
        f"\n✅  CNI tunnel ready ({cni_name}, {tunnel_type}"
        + (" + NAT traversal" if nat else "")
        + ").\n"
        f"   TAP  {ids.local_tap_name}  {identity.pod_ip}/{identity.prefix}\n"
        f"   MAC  {mac_note}\n"
        f"{nat_note}"
        f"   MTU  {mtu}\n"
        f"\n   ping {identity.pod_ip}\n"
        f"   k8s-l2-tunneler clean --owner {ids.owner}  (tears down all tunnels for this owner)\n"
    )
