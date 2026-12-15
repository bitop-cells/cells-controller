//! Live Gateway & reverse-proxy HTTPS ingress data plane (RC84).
//!
//! Compiles active `cp_ingress_routes` + `cp_services` + `cp_wg_peers` into a
//! verified, anti-hijack `RoutingTable`, renders deterministic Traefik dynamic
//! YAML and Caddy v2 JSON configs, and provides an opt-in in-process async
//! HTTP/1.1 + WebSocket upgrade reverse-proxy listener (`CELLS_GATEWAY_LISTEN`).
//!
//! Zero unsafe code, strict fail-closed auth & routing, bounded timeouts/reads.

use super::*;
use cells_core::long_services::{
    IngressAuthMode, IngressRoute, IngressTlsMode, LongRunningService, ServiceHealth,
    valid_hostname, validate_route_hostname,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
    rt::{Read as HyperRead, ReadBuf, Write as HyperWrite},
    server::conn::http1,
    service::service_fn,
    upgrade::Upgraded,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::RwLock,
};
use tokio::{
    net::{TcpListener as TokioTcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

pub(crate) const DEFAULT_ACME_RESOLVER: &str = "letsencrypt";
pub(crate) const DEFAULT_FORWARD_AUTH_URL: &str = "http://127.0.0.1:8081/v1/ingress/auth";
pub(crate) const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_WS_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const MAX_CONCURRENT_PROXY_CONNS: usize = 64;

/// Mesh endpoint view for a worker host (populated from `cp_wg_peers` when `net-plane` is enabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MeshPeer {
    pub(crate) host: String,
    pub(crate) mesh_ip: String,
    pub(crate) direct_routing_enabled: bool,
    pub(crate) online: bool,
}

#[cfg(feature = "net-plane")]
impl From<&cells_core::net_plane::WgPeer> for MeshPeer {
    fn from(peer: &cells_core::net_plane::WgPeer) -> Self {
        Self {
            host: peer.host.clone(),
            mesh_ip: peer.mesh_ip.clone(),
            direct_routing_enabled: peer.direct_routing_enabled,
            online: peer.status != cells_core::net_plane::WgPeerStatus::Offline,
        }
    }
}

/// Options governing route compilation and Traefik/Caddy config rendering.
#[derive(Debug, Clone, Default)]
pub(crate) struct GatewayCompileOptions {
    pub(crate) relay_fallback: Option<IpAddr>,
    pub(crate) allowed_base_domains: Vec<String>,
    pub(crate) forward_auth_url: Option<String>,
    pub(crate) acme_resolver: Option<String>,
}

impl GatewayCompileOptions {
    pub(crate) fn from_env() -> Self {
        let relay_fallback = env::var("CELLS_GATEWAY_RELAY_IP")
            .ok()
            .and_then(|s| s.trim().parse::<IpAddr>().ok());
        let allowed_base_domains = env::var("CELLS_INGRESS_BASE_DOMAINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let forward_auth_url = env::var("CELLS_GATEWAY_FORWARD_AUTH_URL")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let acme_resolver = env::var("CELLS_GATEWAY_ACME_RESOLVER")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self {
            relay_fallback,
            allowed_base_domains,
            forward_auth_url,
            acme_resolver,
        }
    }

    fn effective_forward_auth_url(&self) -> &str {
        self.forward_auth_url
            .as_deref()
            .unwrap_or(DEFAULT_FORWARD_AUTH_URL)
    }

    fn effective_acme_resolver(&self) -> &str {
        self.acme_resolver
            .as_deref()
            .unwrap_or(DEFAULT_ACME_RESOLVER)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BackendTransport {
    WgMesh,
    RelayFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CompiledRoute {
    pub(crate) route_id: String,
    pub(crate) hostname: String,
    pub(crate) path_prefix: String,
    pub(crate) project_id: String,
    pub(crate) owner: String,
    pub(crate) target_service_id: String,
    pub(crate) target_host: String,
    pub(crate) backend_addr: SocketAddr,
    pub(crate) backend_url: String,
    pub(crate) transport: BackendTransport,
    pub(crate) websocket: bool,
    pub(crate) tls_mode: IngressTlsMode,
    pub(crate) auth_mode: IngressAuthMode,
    pub(crate) allowed_teams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RejectedRoute {
    pub(crate) route_id: String,
    pub(crate) hostname: String,
    pub(crate) path_prefix: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct RoutingTable {
    pub(crate) routes: Vec<CompiledRoute>,
    pub(crate) rejected: Vec<RejectedRoute>,
}

fn format_http_url(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("http://{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("http://[{}]:{}", v6.ip(), v6.port()),
    }
}

fn format_dial_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

impl RoutingTable {
    /// Compile active ingress routes, services, and WireGuard peers into a verified,
    /// deterministic `RoutingTable`. Fails closed on disabled routes, missing/stopped
    /// services, cross-tenant targeting, hostname/path collisions, and unresolvable peers.
    pub(crate) fn compile(
        routes: &[IngressRoute],
        services: &[LongRunningService],
        peers: &[MeshPeer],
        opts: &GatewayCompileOptions,
    ) -> Self {
        let mut sorted_routes: Vec<&IngressRoute> = routes.iter().collect();
        sorted_routes.sort_by(|a, b| {
            a.hostname
                .cmp(&b.hostname)
                .then_with(|| a.path_prefix.cmp(&b.path_prefix))
                .then_with(|| a.id.cmp(&b.id))
        });

        let service_map: BTreeMap<&str, &LongRunningService> =
            services.iter().map(|s| (s.id.as_str(), s)).collect();
        let peer_map: BTreeMap<&str, &MeshPeer> =
            peers.iter().map(|p| (p.host.as_str(), p)).collect();

        // Pre-scan enabled valid routes to detect exact (hostname, path_prefix)
        // duplicates AND cross-tenant hostname collisions fail-closed.
        let mut binding_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        let mut host_owners: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for route in &sorted_routes {
            if route.enabled && route.valid() {
                *binding_counts
                    .entry((route.hostname.as_str(), route.path_prefix.as_str()))
                    .or_insert(0) += 1;
                host_owners
                    .entry(route.hostname.as_str())
                    .or_default()
                    .insert(route.owner.as_str());
            }
        }

        let mut compiled = Vec::new();
        let mut rejected = Vec::new();

        for route in sorted_routes {
            let reject = |reason: &str, rejected: &mut Vec<RejectedRoute>| {
                rejected.push(RejectedRoute {
                    route_id: route.id.clone(),
                    hostname: route.hostname.clone(),
                    path_prefix: route.path_prefix.clone(),
                    reason: reason.to_owned(),
                });
            };

            if !route.valid() {
                reject("invalid_route", &mut rejected);
                continue;
            }
            if !route.enabled {
                reject("route_disabled", &mut rejected);
                continue;
            }
            if !opts.allowed_base_domains.is_empty()
                && !validate_route_hostname(&route.hostname, &opts.allowed_base_domains)
            {
                reject("disallowed_hostname", &mut rejected);
                continue;
            }
            if host_owners
                .get(route.hostname.as_str())
                .is_some_and(|owners| owners.len() > 1)
            {
                reject("hostname_owner_collision", &mut rejected);
                continue;
            }
            if binding_counts
                .get(&(route.hostname.as_str(), route.path_prefix.as_str()))
                .is_some_and(|&count| count > 1)
            {
                reject("duplicate_hostname_path", &mut rejected);
                continue;
            }

            let Some(service) = service_map.get(route.target_service_id.as_str()) else {
                reject("service_not_found", &mut rejected);
                continue;
            };
            if !service.valid() {
                reject("invalid_service", &mut rejected);
                continue;
            }
            if service.owner != route.owner || service.project_id != route.project_id {
                reject("service_owner_mismatch", &mut rejected);
                continue;
            }
            if !service.desired_running || service.health == ServiceHealth::Stopped {
                reject("service_stopped", &mut rejected);
                continue;
            }
            let Some(target_host) = service.host.as_deref() else {
                reject("service_unplaced", &mut rejected);
                continue;
            };

            let resolved = if let Some(peer) = peer_map.get(target_host)
                && peer.online
                && peer.direct_routing_enabled
                && let Ok(ip) = peer.mesh_ip.parse::<IpAddr>()
            {
                Some((ip, BackendTransport::WgMesh))
            } else {
                opts.relay_fallback
                    .map(|ip| (ip, BackendTransport::RelayFallback))
            };

            let Some((backend_ip, transport)) = resolved else {
                reject("no_mesh_or_relay_endpoint", &mut rejected);
                continue;
            };

            let backend_addr = SocketAddr::new(backend_ip, route.target_port);
            let mut allowed_teams = route.allowed_teams.clone();
            allowed_teams.sort();

            compiled.push(CompiledRoute {
                route_id: route.id.clone(),
                hostname: route.hostname.clone(),
                path_prefix: route.path_prefix.clone(),
                project_id: route.project_id.clone(),
                owner: route.owner.clone(),
                target_service_id: route.target_service_id.clone(),
                target_host: target_host.to_owned(),
                backend_addr,
                backend_url: format_http_url(backend_addr),
                transport,
                websocket: route.websocket,
                tls_mode: route.tls_mode,
                auth_mode: route.auth_mode,
                allowed_teams,
            });
        }

        Self {
            routes: compiled,
            rejected,
        }
    }

    /// Look up the most specific route matching canonical `Host` + longest `path_prefix`.
    pub(crate) fn lookup(&self, host_header: &str, request_path: &str) -> Option<&CompiledRoute> {
        let host = normalize_host_header(host_header)?;
        if !valid_request_path(request_path) {
            return None;
        }
        self.routes
            .iter()
            .filter(|route| {
                route.hostname == host && path_matches_prefix(request_path, &route.path_prefix)
            })
            .max_by(|a, b| {
                a.path_prefix
                    .len()
                    .cmp(&b.path_prefix.len())
                    .then_with(|| b.route_id.cmp(&a.route_id))
            })
    }
}

/// Normalize and strictly validate an HTTP `Host` header (stripping optional valid `:port`).
pub(crate) fn normalize_host_header(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 260
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'@')
    {
        return None;
    }
    let host_part = if let Some((h, port_str)) = raw.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 || port.to_string() != port_str {
            return None;
        }
        h
    } else {
        raw
    };
    let lowered = host_part.to_ascii_lowercase();
    valid_hostname(&lowered).then_some(lowered)
}

/// Validate an incoming request path for routing: must start with `/`, no control chars,
/// no backslashes, and no `.` or `..` traversal segments.
pub(crate) fn valid_request_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() > 2048
        || path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#' || b == b'?')
    {
        return false;
    }
    if path == "/" {
        return true;
    }
    !path[1..].split('/').any(|seg| seg == "." || seg == "..")
}

/// Segment-boundary prefix matching: `"/api"` matches `"/api"` and `"/api/v1"`,
/// never `"/apiv2"`.
pub(crate) fn path_matches_prefix(request_path: &str, path_prefix: &str) -> bool {
    if path_prefix == "/" {
        return request_path.starts_with('/');
    }
    request_path == path_prefix
        || request_path
            .strip_prefix(path_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Deterministic Traefik v2/v3 dynamic YAML renderer.
pub(crate) fn render_traefik_yaml(table: &RoutingTable, opts: &GatewayCompileOptions) -> String {
    let mut out = String::new();
    let acme_resolver = opts.effective_acme_resolver();
    let forward_auth = opts.effective_forward_auth_url();

    let http_routes: Vec<&CompiledRoute> = table
        .routes
        .iter()
        .filter(|r| r.tls_mode != IngressTlsMode::Passthrough)
        .collect();
    let tcp_routes: Vec<&CompiledRoute> = table
        .routes
        .iter()
        .filter(|r| r.tls_mode == IngressTlsMode::Passthrough)
        .collect();

    let mut need_internal_ca = false;
    let mut need_mtls = false;

    out.push_str("# Auto-generated by cells-controller (RC84) — deterministic dynamic config\n");
    out.push_str("http:\n");
    if http_routes.is_empty() {
        out.push_str("  routers: {}\n");
        out.push_str("  middlewares: {}\n");
        out.push_str("  services: {}\n");
    } else {
        out.push_str("  routers:\n");
        for route in &http_routes {
            let router_name = format!("cells-{}", route.route_id);
            let service_name = format!("cells-svc-{}", route.route_id);
            let priority = 100usize.saturating_add(route.path_prefix.len());
            let rule = if route.path_prefix == "/" {
                format!("Host(`{}`)", route.hostname)
            } else {
                format!(
                    "Host(`{}`) && PathPrefix(`{}`)",
                    route.hostname, route.path_prefix
                )
            };
            out.push_str(&format!("    {router_name}:\n"));
            out.push_str(&format!("      rule: \"{rule}\"\n"));
            out.push_str(&format!("      priority: {priority}\n"));
            out.push_str("      entryPoints:\n        - \"websecure\"\n");
            out.push_str(&format!("      service: \"{service_name}\"\n"));
            if matches!(
                route.auth_mode,
                IngressAuthMode::PortalOidc | IngressAuthMode::TeamOnly
            ) {
                out.push_str(&format!(
                    "      middlewares:\n        - \"cells-auth-{}\"\n",
                    route.route_id
                ));
            }
            out.push_str("      tls:\n");
            match route.tls_mode {
                IngressTlsMode::AutoAcme => {
                    out.push_str(&format!("        certResolver: \"{acme_resolver}\"\n"));
                }
                IngressTlsMode::InternalCa => {
                    need_internal_ca = true;
                    out.push_str("        options: \"cells-internal-ca\"\n");
                }
                IngressTlsMode::Passthrough => {}
            }
            if route.auth_mode == IngressAuthMode::Mtls {
                need_mtls = true;
                out.push_str("        options: \"cells-mtls\"\n");
            }
        }

        let auth_routes: Vec<&CompiledRoute> = http_routes
            .iter()
            .copied()
            .filter(|r| {
                matches!(
                    r.auth_mode,
                    IngressAuthMode::PortalOidc | IngressAuthMode::TeamOnly
                )
            })
            .collect();
        if auth_routes.is_empty() {
            out.push_str("  middlewares: {}\n");
        } else {
            out.push_str("  middlewares:\n");
            for route in auth_routes {
                let auth_uri = match route.auth_mode {
                    IngressAuthMode::PortalOidc => {
                        format!("{forward_auth}?mode=portal_oidc&route={}", route.route_id)
                    }
                    IngressAuthMode::TeamOnly => {
                        let teams = route.allowed_teams.join(",");
                        format!(
                            "{forward_auth}?mode=team_allowlist&teams={teams}&route={}",
                            route.route_id
                        )
                    }
                    _ => continue,
                };
                out.push_str(&format!("    cells-auth-{}:\n", route.route_id));
                out.push_str("      forwardAuth:\n");
                out.push_str(&format!("        address: \"{auth_uri}\"\n"));
                out.push_str("        trustForwardHeader: false\n");
                out.push_str("        authResponseHeaders:\n");
                out.push_str("          - \"X-Cells-User\"\n");
                out.push_str("          - \"X-Cells-Teams\"\n");
            }
        }

        out.push_str("  services:\n");
        for route in &http_routes {
            out.push_str(&format!("    cells-svc-{}:\n", route.route_id));
            out.push_str("      loadBalancer:\n");
            out.push_str("        passHostHeader: true\n");
            out.push_str("        servers:\n");
            out.push_str(&format!("          - url: \"{}\"\n", route.backend_url));
        }
    }

    if !tcp_routes.is_empty() {
        out.push_str("tcp:\n");
        out.push_str("  routers:\n");
        for route in &tcp_routes {
            out.push_str(&format!("    cells-tcp-{}:\n", route.route_id));
            out.push_str(&format!("      rule: \"HostSNI(`{}`)\"\n", route.hostname));
            out.push_str("      entryPoints:\n        - \"websecure\"\n");
            out.push_str(&format!(
                "      service: \"cells-tcp-svc-{}\"\n",
                route.route_id
            ));
            out.push_str("      tls:\n        passthrough: true\n");
        }
        out.push_str("  services:\n");
        for route in &tcp_routes {
            out.push_str(&format!("    cells-tcp-svc-{}:\n", route.route_id));
            out.push_str("      loadBalancer:\n");
            out.push_str("        servers:\n");
            out.push_str(&format!(
                "          - address: \"{}\"\n",
                format_dial_addr(route.backend_addr)
            ));
        }
    }

    if need_internal_ca || need_mtls {
        out.push_str("tls:\n");
        out.push_str("  options:\n");
        if need_internal_ca {
            out.push_str("    cells-internal-ca:\n");
            out.push_str("      minVersion: \"VersionTLS13\"\n");
        }
        if need_mtls {
            out.push_str("    cells-mtls:\n");
            out.push_str("      minVersion: \"VersionTLS13\"\n");
            out.push_str("      clientAuth:\n");
            out.push_str("        clientAuthType: \"RequireAndVerifyClientCert\"\n");
        }
    }

    out
}

/// Deterministic Caddy v2 JSON renderer.
/// Orders routes by `(hostname ASC, path_prefix.len() DESC, path_prefix ASC, route_id ASC)`
/// so Caddy's top-down evaluation always selects the longest matching `path_prefix`.
pub(crate) fn render_caddy_json(table: &RoutingTable, opts: &GatewayCompileOptions) -> Value {
    let forward_auth = opts.effective_forward_auth_url();
    let mut ordered: Vec<&CompiledRoute> = table.routes.iter().collect();
    ordered.sort_by(|a, b| {
        a.hostname
            .cmp(&b.hostname)
            .then_with(|| b.path_prefix.len().cmp(&a.path_prefix.len()))
            .then_with(|| a.path_prefix.cmp(&b.path_prefix))
            .then_with(|| a.route_id.cmp(&b.route_id))
    });

    let mut acme_hosts = BTreeSet::new();
    let mut internal_ca_hosts = BTreeSet::new();
    let mut mtls_hosts = BTreeSet::new();
    let mut caddy_routes = Vec::with_capacity(ordered.len());

    for route in ordered {
        match route.tls_mode {
            IngressTlsMode::AutoAcme => {
                acme_hosts.insert(route.hostname.clone());
            }
            IngressTlsMode::InternalCa => {
                internal_ca_hosts.insert(route.hostname.clone());
            }
            IngressTlsMode::Passthrough => {}
        }
        if route.auth_mode == IngressAuthMode::Mtls {
            mtls_hosts.insert(route.hostname.clone());
        }

        let path_match = if route.path_prefix == "/" {
            vec!["/*".to_owned()]
        } else {
            vec![
                route.path_prefix.clone(),
                format!("{}/*", route.path_prefix),
            ]
        };

        let mut handlers = Vec::new();
        match route.auth_mode {
            IngressAuthMode::PortalOidc => {
                handlers.push(json!({
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": forward_auth}],
                    "rewrite": {
                        "method": "GET",
                        "uri": format!("/v1/ingress/auth?mode=portal_oidc&route={}", route.route_id)
                    },
                    "headers": {
                        "request": {
                            "set": {
                                "X-Forwarded-Uri": ["{http.request.uri}"],
                                "X-Forwarded-Host": ["{http.request.host}"]
                            }
                        }
                    },
                    "handle_response": [
                        {
                            "match": {"status_code": [2]},
                            "routes": []
                        }
                    ]
                }));
            }
            IngressAuthMode::TeamOnly => {
                let teams = route.allowed_teams.join(",");
                handlers.push(json!({
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": forward_auth}],
                    "rewrite": {
                        "method": "GET",
                        "uri": format!("/v1/ingress/auth?mode=team_allowlist&teams={teams}&route={}", route.route_id)
                    },
                    "headers": {
                        "request": {
                            "set": {
                                "X-Forwarded-Uri": ["{http.request.uri}"],
                                "X-Forwarded-Host": ["{http.request.host}"]
                            }
                        }
                    },
                    "handle_response": [
                        {
                            "match": {"status_code": [2]},
                            "routes": []
                        }
                    ]
                }));
            }
            IngressAuthMode::Public | IngressAuthMode::Mtls => {}
        }

        handlers.push(json!({
            "handler": "reverse_proxy",
            "upstreams": [{"dial": format_dial_addr(route.backend_addr)}],
            "headers": {
                "request": {
                    "set": {
                        "X-Forwarded-Proto": ["https"],
                        "X-Cells-Route-Id": [route.route_id],
                        "X-Cells-Auth-Mode": [route.auth_mode.as_str()]
                    }
                }
            }
        }));

        caddy_routes.push(json!({
            "@id": format!("cells-{}", route.route_id),
            "match": [{
                "host": [route.hostname],
                "path": path_match
            }],
            "handle": handlers,
            "terminal": true
        }));
    }

    let mut tls_policies = Vec::new();
    if !acme_hosts.is_empty() {
        tls_policies.push(json!({
            "subjects": acme_hosts.into_iter().collect::<Vec<_>>(),
            "issuers": [{"module": "acme"}]
        }));
    }
    if !internal_ca_hosts.is_empty() {
        tls_policies.push(json!({
            "subjects": internal_ca_hosts.into_iter().collect::<Vec<_>>(),
            "issuers": [{"module": "internal"}]
        }));
    }

    let mut server = json!({
        "listen": [":443"],
        "routes": caddy_routes
    });
    if !mtls_hosts.is_empty() {
        server["tls_connection_policies"] = json!([
            {
                "match": {"sni": mtls_hosts.into_iter().collect::<Vec<_>>()},
                "client_authentication": {"mode": "require_and_verify"}
            },
            {}
        ]);
    }

    json!({
        "apps": {
            "http": {
                "servers": {
                    "cells_ingress": server
                }
            },
            "tls": {
                "automation": {
                    "policies": tls_policies
                }
            }
        }
    })
}

/// Read-only payload returned by `GET /v1/admin/ingress/gateway-config`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct GatewayConfigSummary {
    pub(crate) active_routes: usize,
    pub(crate) rejected_routes: usize,
    pub(crate) gateway_listen: Option<String>,
    pub(crate) routes: Vec<CompiledRoute>,
    pub(crate) rejected: Vec<RejectedRoute>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GatewayConfigResponse {
    pub(crate) summary: GatewayConfigSummary,
    pub(crate) traefik_yaml: String,
    pub(crate) caddy_json: Value,
}

pub(crate) fn build_gateway_config_response(
    table: &RoutingTable,
    opts: &GatewayCompileOptions,
    gateway_listen: Option<String>,
) -> GatewayConfigResponse {
    GatewayConfigResponse {
        summary: GatewayConfigSummary {
            active_routes: table.routes.len(),
            rejected_routes: table.rejected.len(),
            gateway_listen,
            routes: table.routes.clone(),
            rejected: table.rejected.clone(),
        },
        traefik_yaml: render_traefik_yaml(table, opts),
        caddy_json: render_caddy_json(table, opts),
    }
}

/// Verified principal bound to a static bearer token for reverse-proxy auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BearerPrincipal {
    pub(crate) user: String,
    pub(crate) teams: BTreeSet<String>,
}

/// Fail-closed authentication configuration for the live reverse-proxy listener.
#[derive(Debug, Clone, Default)]
pub(crate) struct GatewayAuthConfig {
    /// Shared secret validating `X-Cells-Proxy-Secret` when an upstream portal
    /// forward-auth / OIDC / mTLS terminator injects identity headers.
    pub(crate) proxy_secret: Option<String>,
    /// Verified bearer tokens (`token -> BearerPrincipal`).
    pub(crate) bearer_tokens: BTreeMap<String, BearerPrincipal>,
}

impl GatewayAuthConfig {
    pub(crate) fn from_env() -> Self {
        let proxy_secret = env::var("CELLS_GATEWAY_AUTH_SECRET")
            .ok()
            .filter(|s| !s.is_empty());
        let mut bearer_tokens = BTreeMap::new();
        if let Ok(token) = env::var("CELLS_GATEWAY_BEARER_TOKEN")
            && !token.is_empty()
        {
            let teams = env::var("CELLS_GATEWAY_BEARER_TEAMS")
                .ok()
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            bearer_tokens.insert(
                token,
                BearerPrincipal {
                    user: "gateway-token".into(),
                    teams,
                },
            );
        }
        Self {
            proxy_secret,
            bearer_tokens,
        }
    }
}

/// Constant-time comparison via SHA-256 digest equality (zero unsafe).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedIdentity {
    pub(crate) user: String,
    pub(crate) teams: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthDecision {
    Allow,
    Unauthorized,
    Forbidden,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_verified_identity(
    headers: &HeaderMap,
    auth: &GatewayAuthConfig,
) -> Option<VerifiedIdentity> {
    // 1. Check verified Authorization: Bearer <token>
    if let Some(auth_hdr) = header_str(headers, "authorization")
        && let Some(token) = auth_hdr.strip_prefix("Bearer ").map(str::trim)
        && !token.is_empty()
    {
        for (expected, principal) in &auth.bearer_tokens {
            if constant_time_eq(token, expected) {
                return Some(VerifiedIdentity {
                    user: principal.user.clone(),
                    teams: principal.teams.clone(),
                });
            }
        }
    }

    // 2. Check verified portal proxy secret + identity headers
    if let Some(expected_secret) = auth.proxy_secret.as_deref()
        && let Some(presented) = header_str(headers, "x-cells-proxy-secret")
        && constant_time_eq(presented, expected_secret)
        && let Some(user) = header_str(headers, "x-cells-user")
    {
        let teams = header_str(headers, "x-cells-teams")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        return Some(VerifiedIdentity {
            user: user.to_owned(),
            teams,
        });
    }

    None
}

/// Fail-closed auth check for an incoming reverse-proxy request against a compiled route.
pub(crate) fn enforce_route_auth(
    route: &CompiledRoute,
    headers: &HeaderMap,
    auth: &GatewayAuthConfig,
) -> AuthDecision {
    match route.auth_mode {
        IngressAuthMode::Public => AuthDecision::Allow,
        IngressAuthMode::PortalOidc => match extract_verified_identity(headers, auth) {
            Some(_) => AuthDecision::Allow,
            None => AuthDecision::Unauthorized,
        },
        IngressAuthMode::TeamOnly => {
            let Some(identity) = extract_verified_identity(headers, auth) else {
                return AuthDecision::Unauthorized;
            };
            if route
                .allowed_teams
                .iter()
                .any(|team| identity.teams.contains(team))
            {
                AuthDecision::Allow
            } else {
                AuthDecision::Forbidden
            }
        }
        IngressAuthMode::Mtls => {
            let Some(expected_secret) = auth.proxy_secret.as_deref() else {
                return AuthDecision::Unauthorized;
            };
            let secret_ok = header_str(headers, "x-cells-proxy-secret")
                .is_some_and(|v| constant_time_eq(v, expected_secret));
            let cert_ok = header_str(headers, "x-cells-client-cert-verified") == Some("true");
            let subject_ok = header_str(headers, "x-cells-client-subject").is_some();
            if secret_ok && cert_ok && subject_ok {
                AuthDecision::Allow
            } else {
                AuthDecision::Unauthorized
            }
        }
    }
}

/// Runtime proxy listener configuration.
#[derive(Debug, Clone)]
pub(crate) struct ProxyConfig {
    pub(crate) auth: GatewayAuthConfig,
    pub(crate) forwarded_proto: String,
    pub(crate) connect_timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) ws_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            auth: GatewayAuthConfig::default(),
            forwarded_proto: "https".into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            ws_timeout: DEFAULT_WS_TIMEOUT,
        }
    }
}

impl ProxyConfig {
    pub(crate) fn from_env() -> Self {
        let forwarded_proto = env::var("CELLS_GATEWAY_FORWARDED_PROTO")
            .ok()
            .filter(|v| matches!(v.as_str(), "http" | "https"))
            .unwrap_or_else(|| "https".into());
        Self {
            auth: GatewayAuthConfig::from_env(),
            forwarded_proto,
            ..Self::default()
        }
    }
}

/// Shared, thread-safe gateway routing table & listener metadata attached to `Hub`.
#[derive(Clone, Default)]
pub(crate) struct GatewayState {
    table: Arc<RwLock<RoutingTable>>,
    listen_addr: Arc<Mutex<Option<String>>>,
}

impl GatewayState {
    pub(crate) fn table_arc(&self) -> Arc<RwLock<RoutingTable>> {
        self.table.clone()
    }

    pub(crate) fn set_listen_addr(&self, addr: Option<String>) {
        if let Ok(mut guard) = self.listen_addr.lock() {
            *guard = addr;
        }
    }

    pub(crate) fn listen_addr(&self) -> Option<String> {
        self.listen_addr.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn update(&self, table: RoutingTable) {
        if let Ok(mut guard) = self.table.write() {
            *guard = table;
        }
    }
}

/// Load `cp_ingress_routes`, `cp_services`, and `cp_wg_peers` from `Hub`'s PostgreSQL
/// writer, compile a verified `RoutingTable`, update `hub.ingress_gateway`, and return it.
pub(crate) fn refresh_from_hub(
    hub: &Hub,
) -> Result<(RoutingTable, GatewayCompileOptions), cells_controller::pg::tasks::Error> {
    let Some(writer) = hub.writer.as_ref() else {
        return Err(cells_controller::pg::tasks::Error::Unavailable);
    };
    let routes = writer.list_ingress_routes(None)?;
    let services = writer.list_services(None)?;
    #[cfg(feature = "net-plane")]
    let peers: Vec<MeshPeer> = writer.list_wg_peers()?.iter().map(MeshPeer::from).collect();
    #[cfg(not(feature = "net-plane"))]
    let peers: Vec<MeshPeer> = Vec::new();

    let opts = GatewayCompileOptions::from_env();
    let table = RoutingTable::compile(&routes, &services, &peers, &opts);
    hub.ingress_gateway.update(table.clone());
    Ok((table, opts))
}

/// Standard RFC 7230 / 9110 hop-by-hop headers (lowercase).
fn is_standard_hop_by_hop(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Sensitive / spoofable headers stripped from untrusted client requests before forwarding.
fn is_stripped_client_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "forwarded"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-forwarded-for"
            | "x-real-ip"
            | "x-cells-proxy-secret"
    )
}

/// Collect header names nominated inside `Connection: ...` headers (lowercased).
fn connection_nominated_headers(headers: &HeaderMap) -> BTreeSet<String> {
    let mut nominated = BTreeSet::new();
    for value in headers.get_all("connection") {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    nominated.insert(t);
                }
            }
        }
    }
    nominated
}

/// Detect whether an incoming HTTP/1.1 request is a WebSocket upgrade handshake.
pub(crate) fn is_websocket_upgrade_request(method: &Method, headers: &HeaderMap) -> bool {
    if *method != Method::GET {
        return false;
    }
    let has_upgrade_conn = headers.get_all("connection").iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
    });
    let has_ws_upgrade = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let has_ws_key = header_str(headers, "sec-websocket-key").is_some();
    has_upgrade_conn && has_ws_upgrade && has_ws_key
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// Build sanitized upstream headers: strips hop-by-hop + spoofable headers, sets
/// safe `X-Forwarded-Proto/Host/For`, and preserves WebSocket upgrade headers iff `is_ws`.
pub(crate) fn build_upstream_headers(
    incoming: &HeaderMap,
    route: &CompiledRoute,
    peer_ip: IpAddr,
    forwarded_proto: &str,
    body_len: usize,
    is_ws: bool,
) -> Option<Vec<(String, String)>> {
    let nominated = connection_nominated_headers(incoming);
    let mut out = Vec::with_capacity(incoming.len() + 6);

    out.push(("Host".into(), route.hostname.clone()));
    if is_ws {
        out.push(("Connection".into(), "Upgrade".into()));
        out.push(("Upgrade".into(), "websocket".into()));
    } else {
        out.push(("Connection".into(), "close".into()));
        if body_len > 0 {
            out.push(("Content-Length".into(), body_len.to_string()));
        }
    }
    out.push(("X-Forwarded-Proto".into(), forwarded_proto.to_owned()));
    out.push(("X-Forwarded-Host".into(), route.hostname.clone()));
    out.push(("X-Forwarded-For".into(), peer_ip.to_string()));

    for (name, value) in incoming {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || is_standard_hop_by_hop(&lower)
            || nominated.contains(&lower)
            || is_stripped_client_header(&lower)
        {
            continue;
        }
        let val_str = value.to_str().ok()?;
        if contains_crlf_or_nul(&lower) || contains_crlf_or_nul(val_str) {
            return None;
        }
        out.push((name.as_str().to_owned(), val_str.to_owned()));
    }

    if is_ws {
        for ws_hdr in [
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-protocol",
            "sec-websocket-extensions",
        ] {
            if let Some(val) = incoming.get(ws_hdr).and_then(|v| v.to_str().ok()) {
                if contains_crlf_or_nul(val) {
                    return None;
                }
                // Avoid duplicate if already copied above (it wasn't hop-by-hop unless nominated).
                if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(ws_hdr)) {
                    out.push((ws_hdr.to_owned(), val.to_owned()));
                }
            }
        }
    }

    Some(out)
}

async fn write_all_tcp(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.writable().await?;
        match stream.try_write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream write zero",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn read_tcp_chunk(stream: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

struct ParsedUpstreamHead {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body_prefix: Vec<u8>,
}

async fn read_upstream_head(stream: &TcpStream) -> io::Result<ParsedUpstreamHead> {
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err(fail("upstream response headers exceed limit"));
        }
        let take = (MAX_RESPONSE_HEADER_BYTES - raw.len()).min(buf.len());
        let n = read_tcp_chunk(stream, &mut buf[..take]).await?;
        if n == 0 {
            return Err(fail("upstream closed before end of headers"));
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let head_str =
        std::str::from_utf8(&raw[..head_end]).map_err(|_| fail("non-utf8 upstream headers"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| fail("empty upstream status"))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| fail("invalid upstream HTTP version"))?;
    if rest.len() < 3 {
        return Err(fail("short upstream status code"));
    }
    let code: u16 = rest[..3]
        .parse()
        .map_err(|_| fail("invalid upstream status code"))?;
    let status = StatusCode::from_u16(code).map_err(|_| fail("bad upstream status"))?;

    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| fail("malformed upstream header"))?;
        headers.push((k.trim().to_owned(), v.trim().to_owned()));
    }
    let body_prefix = raw[head_end + 4..].to_vec();
    Ok(ParsedUpstreamHead {
        status,
        headers,
        body_prefix,
    })
}

async fn read_chunked_body(
    stream: &TcpStream,
    mut buf: Vec<u8>,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut cursor = 0usize;
    let mut tmp = [0u8; 4096];

    loop {
        // Ensure we have the chunk-size line ending in \r\n.
        let line_rel = loop {
            if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() - cursor > 1024 {
                return Err(fail("chunk size line too long"));
            }
            let n = read_tcp_chunk(stream, &mut tmp).await?;
            if n == 0 {
                return Err(fail("unexpected EOF in chunked header"));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let line = std::str::from_utf8(&buf[cursor..cursor + line_rel])
            .map_err(|_| fail("invalid chunk size"))?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| fail("bad hex chunk size"))?;
        cursor += line_rel + 2;

        if chunk_len == 0 {
            break;
        }
        if decoded.len().saturating_add(chunk_len) > limit {
            return Err(fail("upstream chunked body exceeds limit"));
        }

        // Ensure chunk_len + trailing \r\n bytes are buffered.
        let needed = cursor.saturating_add(chunk_len).saturating_add(2);
        while buf.len() < needed {
            let n = read_tcp_chunk(stream, &mut tmp).await?;
            if n == 0 {
                return Err(fail("unexpected EOF in chunked body"));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(fail("missing CRLF after chunk"));
        }
        decoded.extend_from_slice(&buf[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;

        // Compact already-consumed buffer periodically.
        if cursor >= 8192 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(decoded)
}

async fn read_upstream_body(
    stream: &TcpStream,
    method: &Method,
    head: ParsedUpstreamHead,
) -> io::Result<(StatusCode, Vec<(String, String)>, Vec<u8>)> {
    let status = head.status;
    let headers = head.headers;
    let mut body = head.body_prefix;

    if *method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
    {
        return Ok((status, headers, Vec::new()));
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    });
    if is_chunked {
        let decoded = read_chunked_body(stream, body, MAX_RESPONSE_BODY_BYTES).await?;
        return Ok((status, headers, decoded));
    }

    if let Some((_, len_str)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let expected: usize = len_str
            .trim()
            .parse()
            .map_err(|_| fail("invalid upstream content-length"))?;
        if expected > MAX_RESPONSE_BODY_BYTES {
            return Err(fail("upstream content-length exceeds limit"));
        }
        let mut tmp = [0u8; 4096];
        while body.len() < expected {
            let n = read_tcp_chunk(stream, &mut tmp).await?;
            if n == 0 {
                return Err(fail("upstream closed early"));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(expected);
        return Ok((status, headers, body));
    }

    // Close-delimited body (Connection: close was sent to upstream).
    let mut tmp = [0u8; 4096];
    while body.len() <= MAX_RESPONSE_BODY_BYTES {
        let n = read_tcp_chunk(stream, &mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return Err(fail("upstream body exceeds limit"));
    }
    Ok((status, headers, body))
}

async fn hyper_write_all<W: HyperWrite + Unpin>(writer: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *writer).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "relay write zero"));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *writer).poll_flush(cx)).await
}

async fn hyper_read_some<R: HyperRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<usize> {
    poll_fn(|cx| {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *reader).poll_read(cx, read_buf.unfilled()) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

/// Safe, zero-unsafe bidirectional relay between an upgraded Hyper WebSocket stream
/// and a backend TCP stream, without requiring `tokio/io-util`.
async fn relay_websocket(
    mut client: Upgraded,
    backend: TcpStream,
    initial_backend_bytes: Vec<u8>,
) -> io::Result<()> {
    if !initial_backend_bytes.is_empty() {
        hyper_write_all(&mut client, &initial_backend_bytes).await?;
    }
    let mut backend_io = TokioIo::new(backend);
    let mut c2b = [0u8; 4096];
    let mut b2c = [0u8; 4096];

    loop {
        tokio::select! {
            res = hyper_read_some(&mut client, &mut c2b) => {
                let n = res?;
                if n == 0 {
                    break;
                }
                hyper_write_all(&mut backend_io, &c2b[..n]).await?;
            }
            res = hyper_read_some(&mut backend_io, &mut b2c) => {
                let n = res?;
                if n == 0 {
                    break;
                }
                hyper_write_all(&mut client, &b2c[..n]).await?;
            }
        }
    }
    Ok(())
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .unwrap()
}

fn build_client_response(
    status: StatusCode,
    upstream_headers: Vec<(String, String)>,
    body: Vec<u8>,
    preserve_ws_upgrade: bool,
) -> Response<Full<Bytes>> {
    let mut nominated = BTreeSet::new();
    for (k, v) in &upstream_headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    nominated.insert(t);
                }
            }
        }
    }

    let mut builder = Response::builder().status(status);
    for (k, v) in upstream_headers {
        let lower = k.to_ascii_lowercase();
        let keep_ws = preserve_ws_upgrade && matches!(lower.as_str(), "connection" | "upgrade");
        if !keep_ws
            && (is_standard_hop_by_hop(&lower)
                || nominated.contains(&lower)
                || lower == "content-length")
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| plain_response(StatusCode::BAD_GATEWAY, "invalid upstream response"))
}

/// Handle a single incoming reverse-proxy HTTP/1.1 or WebSocket request.
pub(crate) async fn handle_proxy_request(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    table: Arc<RwLock<RoutingTable>>,
    config: Arc<ProxyConfig>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let host_header = match req.headers().get("host").and_then(|v| v.to_str().ok()) {
        Some(h) => h.to_owned(),
        None => return Ok(plain_response(StatusCode::BAD_REQUEST, "missing host")),
    };
    let req_path = req.uri().path().to_owned();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    if contains_crlf_or_nul(&path_and_query) {
        return Ok(plain_response(
            StatusCode::BAD_REQUEST,
            "invalid request uri",
        ));
    }

    let route = {
        let Ok(guard) = table.read() else {
            return Ok(plain_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "routing table unavailable",
            ));
        };
        guard.lookup(&host_header, &req_path).cloned()
    };

    let Some(route) = route else {
        return Ok(plain_response(StatusCode::NOT_FOUND, "route not found"));
    };

    match enforce_route_auth(&route, req.headers(), &config.auth) {
        AuthDecision::Allow => {}
        AuthDecision::Unauthorized => {
            return Ok(plain_response(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        AuthDecision::Forbidden => {
            return Ok(plain_response(StatusCode::FORBIDDEN, "forbidden"));
        }
    }

    let is_ws = is_websocket_upgrade_request(req.method(), req.headers());
    if is_ws && !route.websocket {
        return Ok(plain_response(
            StatusCode::FORBIDDEN,
            "websocket upgrade not enabled for route",
        ));
    }

    let method = req.method().clone();
    if contains_crlf_or_nul(method.as_str()) {
        return Ok(plain_response(StatusCode::BAD_REQUEST, "invalid method"));
    }

    if is_ws {
        let Some(upstream_headers) = build_upstream_headers(
            req.headers(),
            &route,
            peer_addr.ip(),
            &config.forwarded_proto,
            0,
            true,
        ) else {
            return Ok(plain_response(StatusCode::BAD_REQUEST, "invalid headers"));
        };
        let Ok(Ok(backend)) = timeout(
            config.connect_timeout,
            TcpStream::connect(route.backend_addr),
        )
        .await
        else {
            return Ok(plain_response(
                StatusCode::BAD_GATEWAY,
                "backend unreachable",
            ));
        };

        let mut wire = format!("{method} {path_and_query} HTTP/1.1\r\n");
        for (k, v) in upstream_headers {
            wire.push_str(&format!("{k}: {v}\r\n"));
        }
        wire.push_str("\r\n");

        let handshake = timeout(config.request_timeout, async {
            write_all_tcp(&backend, wire.as_bytes()).await?;
            read_upstream_head(&backend).await
        })
        .await;

        let Ok(Ok(head)) = handshake else {
            return Ok(plain_response(
                StatusCode::BAD_GATEWAY,
                "upstream websocket handshake failed",
            ));
        };

        if head.status == StatusCode::SWITCHING_PROTOCOLS {
            let on_upgrade = hyper::upgrade::on(&mut req);
            let ws_timeout = config.ws_timeout;
            let initial_bytes = head.body_prefix;
            tokio::spawn(async move {
                if let Ok(upgraded) = on_upgrade.await {
                    let _ = timeout(
                        ws_timeout,
                        relay_websocket(upgraded, backend, initial_bytes),
                    )
                    .await;
                }
            });
            return Ok(build_client_response(
                head.status,
                head.headers,
                Vec::new(),
                true,
            ));
        }

        let Ok(Ok((status, headers, body))) = timeout(
            config.request_timeout,
            read_upstream_body(&backend, &method, head),
        )
        .await
        else {
            return Ok(plain_response(
                StatusCode::BAD_GATEWAY,
                "upstream read failed",
            ));
        };
        return Ok(build_client_response(status, headers, body, false));
    }

    // Standard HTTP/1.1 request forwarding with bounded body & timeouts.
    let incoming_headers = req.headers().clone();
    let Ok(collected) = Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES)
        .collect()
        .await
    else {
        return Ok(plain_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    };
    let req_body = collected.to_bytes();

    let Some(upstream_headers) = build_upstream_headers(
        &incoming_headers,
        &route,
        peer_addr.ip(),
        &config.forwarded_proto,
        req_body.len(),
        false,
    ) else {
        return Ok(plain_response(StatusCode::BAD_REQUEST, "invalid headers"));
    };

    let Ok(Ok(backend)) = timeout(
        config.connect_timeout,
        TcpStream::connect(route.backend_addr),
    )
    .await
    else {
        return Ok(plain_response(
            StatusCode::BAD_GATEWAY,
            "backend unreachable",
        ));
    };

    let mut wire = format!("{method} {path_and_query} HTTP/1.1\r\n").into_bytes();
    for (k, v) in upstream_headers {
        wire.extend_from_slice(k.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&req_body);

    let exchanged = timeout(config.request_timeout, async {
        write_all_tcp(&backend, &wire).await?;
        let head = read_upstream_head(&backend).await?;
        read_upstream_body(&backend, &method, head).await
    })
    .await;

    match exchanged {
        Ok(Ok((status, headers, body))) => Ok(build_client_response(status, headers, body, false)),
        Ok(Err(_)) => Ok(plain_response(
            StatusCode::BAD_GATEWAY,
            "upstream gateway error",
        )),
        Err(_) => Ok(plain_response(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream timeout",
        )),
    }
}

/// Serve the live HTTP/1.1 + WebSocket reverse-proxy listener on an already-bound `TokioTcpListener`.
pub(crate) async fn serve_proxy_listener(
    listener: TokioTcpListener,
    table: Arc<RwLock<RoutingTable>>,
    config: Arc<ProxyConfig>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));
    while let Ok((socket, peer_addr)) = listener.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let table = table.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let conn_timeout = config.ws_timeout.max(config.request_timeout);
            let svc = service_fn(move |req| {
                handle_proxy_request(req, peer_addr, table.clone(), config.clone())
            });
            let conn = http1::Builder::new()
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(65_536)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(socket), svc)
                .with_upgrades();
            let _ = timeout(conn_timeout, conn).await;
        });
    }
}

/// Opt-in startup hook: binds and spawns the live reverse-proxy listener iff
/// `CELLS_GATEWAY_LISTEN=ip:port` is set in the environment.
pub(crate) fn spawn_if_configured(hub: Arc<Hub>) -> io::Result<()> {
    let Ok(raw_addr) = env::var("CELLS_GATEWAY_LISTEN") else {
        return Ok(());
    };
    let addr: SocketAddr = raw_addr
        .trim()
        .parse()
        .map_err(|_| fail("invalid CELLS_GATEWAY_LISTEN address"))?;
    if addr.ip().is_unspecified() {
        return Err(fail(
            "CELLS_GATEWAY_LISTEN requires an explicit bind address",
        ));
    }
    let std_listener = TcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    hub.ingress_gateway.set_listen_addr(Some(addr.to_string()));

    // Initial routing table refresh before serving requests.
    let _ = refresh_from_hub(&hub);

    let config = Arc::new(ProxyConfig::from_env());
    let table = hub.ingress_gateway.table_arc();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()?;
    thread::Builder::new()
        .name("ingress-gateway".into())
        .spawn(move || {
            runtime.block_on(async move {
                let Ok(listener) = TokioTcpListener::from_std(std_listener) else {
                    return;
                };
                serve_proxy_listener(listener, table, config).await;
            });
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::long_services::{HealthProbe, RestartPolicy};
    use std::net::Ipv4Addr;

    fn sample_service(id: &str, owner: &str, host: Option<&str>) -> LongRunningService {
        LongRunningService {
            id: id.into(),
            name: "api".into(),
            project_id: "proj-core".into(),
            owner: owner.into(),
            team_id: Some("platform".into()),
            runtime: "microvm".into(),
            image_id: "ubuntu:24.04".into(),
            vcpu: 2,
            memory_mib: 1024,
            disk_gib: 8,
            restart_policy: RestartPolicy::Always,
            desired_running: true,
            auto_recover_on_reboot: true,
            health_probe: Some(HealthProbe {
                protocol: "http".into(),
                port: 8080,
                path: Some("/healthz".into()),
                interval_seconds: 15,
                timeout_seconds: 3,
                failure_threshold: 3,
            }),
            shared_mounts: vec![],
            egress_gateway_cell: None,
            current_cell_id: Some(format!("c-{}", "a".repeat(32))),
            host: host.map(str::to_owned),
            health: ServiceHealth::Healthy,
            restart_count: 0,
            backoff_seconds: 0,
            updated_at: 1_700_000_000,
        }
    }

    fn sample_route(
        id: &str,
        hostname: &str,
        path_prefix: &str,
        owner: &str,
        service_id: &str,
        port: u16,
    ) -> IngressRoute {
        IngressRoute {
            id: id.into(),
            hostname: hostname.into(),
            path_prefix: path_prefix.into(),
            project_id: "proj-core".into(),
            owner: owner.into(),
            target_service_id: service_id.into(),
            target_port: port,
            websocket: true,
            tls_mode: IngressTlsMode::AutoAcme,
            auth_mode: IngressAuthMode::Public,
            allowed_teams: vec![],
            enabled: true,
            updated_at: 1_700_000_000,
        }
    }

    fn peer(host: &str, ip: &str, direct: bool, online: bool) -> MeshPeer {
        MeshPeer {
            host: host.into(),
            mesh_ip: ip.into(),
            direct_routing_enabled: direct,
            online,
        }
    }

    #[test]
    fn routing_table_resolves_mesh_relay_and_rejects_disabled_stopped_and_collisions() {
        let mut stopped_svc = sample_service("svc-stopped", "alice", Some("host-a"));
        stopped_svc.desired_running = false;
        stopped_svc.health = ServiceHealth::Stopped;

        let services = vec![
            sample_service("svc-a", "alice", Some("host-a")),
            sample_service("svc-b", "alice", Some("host-b")),
            sample_service("svc-bob", "bob", Some("host-a")),
            stopped_svc,
        ];
        let peers = vec![
            peer("host-a", "10.77.0.10", true, true),
            peer("host-b", "10.77.0.11", false, true), // direct disabled -> uses relay fallback
        ];

        let mut disabled = sample_route(
            "rt-disabled",
            "off.cells.bitop.dev",
            "/",
            "alice",
            "svc-a",
            8080,
        );
        disabled.enabled = false;

        let routes = vec![
            // Valid mesh route at root
            sample_route(
                "rt-root",
                "app.cells.bitop.dev",
                "/",
                "alice",
                "svc-a",
                8080,
            ),
            // Valid longer prefix on same host owned by same owner (uses relay fallback)
            sample_route(
                "rt-api",
                "app.cells.bitop.dev",
                "/api",
                "alice",
                "svc-b",
                9090,
            ),
            // Disabled route -> rejected
            disabled,
            // Stopped service -> rejected
            sample_route(
                "rt-stopped",
                "stop.cells.bitop.dev",
                "/",
                "alice",
                "svc-stopped",
                8080,
            ),
            // Deleted / missing service -> rejected
            sample_route(
                "rt-missing",
                "gone.cells.bitop.dev",
                "/",
                "alice",
                "svc-missing",
                8080,
            ),
            // Cross-tenant hostname hijack attempt (alice + bob on same hostname!) -> BOTH rejected fail-closed
            sample_route(
                "rt-hijack-1",
                "shared.cells.bitop.dev",
                "/",
                "alice",
                "svc-a",
                8080,
            ),
            sample_route(
                "rt-hijack-2",
                "shared.cells.bitop.dev",
                "/admin",
                "bob",
                "svc-bob",
                8080,
            ),
            // Exact duplicate (hostname, path_prefix) collision -> BOTH rejected fail-closed
            sample_route(
                "rt-dup-1",
                "dup.cells.bitop.dev",
                "/v1",
                "alice",
                "svc-a",
                8080,
            ),
            sample_route(
                "rt-dup-2",
                "dup.cells.bitop.dev",
                "/v1",
                "alice",
                "svc-a",
                8081,
            ),
        ];

        let opts = GatewayCompileOptions {
            relay_fallback: Some(IpAddr::V4(Ipv4Addr::new(10, 77, 255, 1))),
            allowed_base_domains: vec!["*.cells.bitop.dev".into()],
            ..Default::default()
        };
        let table = RoutingTable::compile(&routes, &services, &peers, &opts);

        assert_eq!(table.routes.len(), 2);
        assert_eq!(table.rejected.len(), 7);

        // Verify mesh resolution vs relay fallback.
        let r_root = table.lookup("app.cells.bitop.dev", "/index.html").unwrap();
        assert_eq!(r_root.route_id, "rt-root");
        assert_eq!(r_root.transport, BackendTransport::WgMesh);
        assert_eq!(r_root.backend_url, "http://10.77.0.10:8080");

        // Longest path_prefix wins; prefix boundary enforced (/apiv2 falls back to /).
        let r_api = table
            .lookup("APP.CELLS.BITOP.DEV:443", "/api/users")
            .unwrap();
        assert_eq!(r_api.route_id, "rt-api");
        assert_eq!(r_api.transport, BackendTransport::RelayFallback);
        assert_eq!(r_api.backend_url, "http://10.77.255.1:9090");

        let r_boundary = table.lookup("app.cells.bitop.dev", "/apiv2").unwrap();
        assert_eq!(r_boundary.route_id, "rt-root");

        // Colliding hostnames fail closed completely.
        assert!(table.lookup("shared.cells.bitop.dev", "/").is_none());
        assert!(table.lookup("shared.cells.bitop.dev", "/admin").is_none());
        assert!(table.lookup("dup.cells.bitop.dev", "/v1").is_none());

        // Path traversal / spoofed Host header fail closed.
        assert!(
            table
                .lookup("app.cells.bitop.dev", "/api/../secret")
                .is_none()
        );
        assert!(table.lookup("app.cells.bitop.dev@evil.com", "/").is_none());
    }

    #[test]
    fn traefik_yaml_and_caddy_json_are_deterministic_and_complete() {
        let services = vec![sample_service("svc-a", "alice", Some("host-a"))];
        let peers = vec![peer("host-a", "10.77.0.10", true, true)];

        let mut oidc_route = sample_route(
            "rt-oidc",
            "app.cells.bitop.dev",
            "/",
            "alice",
            "svc-a",
            8080,
        );
        oidc_route.auth_mode = IngressAuthMode::PortalOidc;
        oidc_route.tls_mode = IngressTlsMode::AutoAcme;

        let mut team_route = sample_route(
            "rt-team",
            "app.cells.bitop.dev",
            "/admin",
            "alice",
            "svc-a",
            8443,
        );
        team_route.auth_mode = IngressAuthMode::TeamOnly;
        team_route.allowed_teams = vec!["secops".into(), "platform".into()];
        team_route.tls_mode = IngressTlsMode::InternalCa;

        let opts = GatewayCompileOptions {
            acme_resolver: Some("letsencrypt".into()),
            forward_auth_url: Some("http://127.0.0.1:8081/v1/ingress/auth".into()),
            ..Default::default()
        };
        let table = RoutingTable::compile(&[team_route, oidc_route], &services, &peers, &opts);

        let yaml_a = render_traefik_yaml(&table, &opts);
        let yaml_b = render_traefik_yaml(&table, &opts);
        assert_eq!(yaml_a, yaml_b, "Traefik YAML must be byte-deterministic");
        assert!(yaml_a.contains("certResolver: \"letsencrypt\""));
        assert!(yaml_a.contains("options: \"cells-internal-ca\""));
        assert!(yaml_a.contains("forwardAuth:"));
        assert!(yaml_a.contains("mode=portal_oidc&route=rt-oidc"));
        assert!(yaml_a.contains("mode=team_allowlist&teams=platform,secops&route=rt-team"));
        assert!(yaml_a.contains("url: \"http://10.77.0.10:8080\""));
        assert!(yaml_a.contains("url: \"http://10.77.0.10:8443\""));

        let caddy_a = render_caddy_json(&table, &opts);
        let caddy_b = render_caddy_json(&table, &opts);
        assert_eq!(caddy_a, caddy_b, "Caddy JSON must be deterministic");
        let caddy_routes = caddy_a["apps"]["http"]["servers"]["cells_ingress"]["routes"]
            .as_array()
            .unwrap();
        assert_eq!(caddy_routes.len(), 2);
        // Longer prefix (/admin) MUST appear before shorter prefix (/) in Caddy route order.
        assert_eq!(caddy_routes[0]["@id"], "cells-rt-team");
        assert_eq!(caddy_routes[1]["@id"], "cells-rt-oidc");
        assert_eq!(
            caddy_routes[0]["handle"][1]["upstreams"][0]["dial"],
            "10.77.0.10:8443"
        );
    }

    #[test]
    fn auth_mode_enforces_fail_closed_portal_oidc_team_only_bearer_and_mtls() {
        let mut route = CompiledRoute {
            route_id: "rt-01".into(),
            hostname: "app.cells.bitop.dev".into(),
            path_prefix: "/".into(),
            project_id: "proj-core".into(),
            owner: "alice".into(),
            target_service_id: "svc-a".into(),
            target_host: "host-a".into(),
            backend_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            backend_url: "http://127.0.0.1:8080".into(),
            transport: BackendTransport::WgMesh,
            websocket: true,
            tls_mode: IngressTlsMode::AutoAcme,
            auth_mode: IngressAuthMode::PortalOidc,
            allowed_teams: vec!["platform".into()],
        };

        let empty_headers = HeaderMap::new();
        let empty_auth = GatewayAuthConfig::default();

        // Fail-closed with no auth config and no headers.
        assert_eq!(
            enforce_route_auth(&route, &empty_headers, &empty_auth),
            AuthDecision::Unauthorized
        );

        let mut auth = GatewayAuthConfig {
            proxy_secret: Some("super-secret-proxy-key".into()),
            bearer_tokens: BTreeMap::new(),
        };
        auth.bearer_tokens.insert(
            "tok-plat".into(),
            BearerPrincipal {
                user: "alice".into(),
                teams: BTreeSet::from(["platform".into()]),
            },
        );
        auth.bearer_tokens.insert(
            "tok-other".into(),
            BearerPrincipal {
                user: "bob".into(),
                teams: BTreeSet::from(["finance".into()]),
            },
        );

        // Spoofed X-Cells-User without valid X-Cells-Proxy-Secret is rejected.
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-cells-user", HeaderValue::from_static("alice"));
        assert_eq!(
            enforce_route_auth(&route, &spoofed, &auth),
            AuthDecision::Unauthorized
        );

        // Valid proxy secret + user succeeds on PortalOidc.
        let mut verified = HeaderMap::new();
        verified.insert(
            "x-cells-proxy-secret",
            HeaderValue::from_static("super-secret-proxy-key"),
        );
        verified.insert("x-cells-user", HeaderValue::from_static("alice"));
        verified.insert("x-cells-teams", HeaderValue::from_static("platform"));
        assert_eq!(
            enforce_route_auth(&route, &verified, &auth),
            AuthDecision::Allow
        );

        // TeamOnly enforces team allowlist strictly.
        route.auth_mode = IngressAuthMode::TeamOnly;
        assert_eq!(
            enforce_route_auth(&route, &verified, &auth),
            AuthDecision::Allow
        );

        let mut wrong_team = HeaderMap::new();
        wrong_team.insert(
            "authorization",
            HeaderValue::from_static("Bearer tok-other"),
        );
        assert_eq!(
            enforce_route_auth(&route, &wrong_team, &auth),
            AuthDecision::Forbidden
        );

        let mut right_team = HeaderMap::new();
        right_team.insert("authorization", HeaderValue::from_static("Bearer tok-plat"));
        assert_eq!(
            enforce_route_auth(&route, &right_team, &auth),
            AuthDecision::Allow
        );

        // mTLS requires verified cert header + subject + proxy secret.
        route.auth_mode = IngressAuthMode::Mtls;
        assert_eq!(
            enforce_route_auth(&route, &verified, &auth),
            AuthDecision::Unauthorized
        );
        verified.insert(
            "x-cells-client-cert-verified",
            HeaderValue::from_static("true"),
        );
        verified.insert(
            "x-cells-client-subject",
            HeaderValue::from_static("CN=alice"),
        );
        assert_eq!(
            enforce_route_auth(&route, &verified, &auth),
            AuthDecision::Allow
        );

        // Public allows unauthenticated traffic.
        route.auth_mode = IngressAuthMode::Public;
        assert_eq!(
            enforce_route_auth(&route, &empty_headers, &empty_auth),
            AuthDecision::Allow
        );
    }

    #[tokio::test]
    async fn live_proxy_forwards_http_strips_hop_by_hop_enforces_auth_and_upgrades_websocket() {
        // 1. Start a real loopback Hyper HTTP/1.1 + WebSocket backend server.
        let backend_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = backend_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|mut req: Request<Incoming>| async move {
                        let is_ws = is_websocket_upgrade_request(req.method(), req.headers());
                        if is_ws {
                            let ws_key = req
                                .headers()
                                .get("sec-websocket-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let on_upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                if let Ok(mut upgraded) = on_upgrade.await {
                                    let mut buf = [0u8; 64];
                                    if let Ok(n) = hyper_read_some(&mut upgraded, &mut buf).await
                                        && n > 0
                                    {
                                        let mut reply = b"echo:".to_vec();
                                        reply.extend_from_slice(&buf[..n]);
                                        let _ = hyper_write_all(&mut upgraded, &reply).await;
                                    }
                                }
                            });
                            return Ok::<Response<Full<Bytes>>, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header("connection", "Upgrade")
                                    .header("upgrade", "websocket")
                                    .header("sec-websocket-accept", format!("ack-{ws_key}"))
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }

                        // Echo inspected headers + path + body as JSON so client can assert invariants.
                        let proto = req
                            .headers()
                            .get("x-forwarded-proto")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let fwd_host = req
                            .headers()
                            .get("x-forwarded-host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let fwd_for = req
                            .headers()
                            .get("x-forwarded-for")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let has_secret = req.headers().contains_key("x-cells-proxy-secret");
                        let has_keep_alive = req.headers().contains_key("keep-alive");
                        let has_custom_hop = req.headers().contains_key("x-custom-hop");
                        let path_and_q = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_default();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let payload = json!({
                            "path": path_and_q,
                            "proto": proto,
                            "fwd_host": fwd_host,
                            "fwd_for": fwd_for,
                            "has_secret": has_secret,
                            "has_keep_alive": has_keep_alive,
                            "has_custom_hop": has_custom_hop,
                            "body": String::from_utf8_lossy(&body),
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("keep-alive", "timeout=5")
                            .body(Full::new(Bytes::from(
                                serde_json::to_vec(&payload).unwrap(),
                            )))
                            .unwrap())
                    });
                    let conn = http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades();
                    let _ = conn.await;
                });
            }
        });

        // 2. Compile RoutingTable targeting the loopback hyper backend.
        let services = vec![sample_service("svc-api", "alice", Some("host-loopback"))];
        let peers = vec![peer("host-loopback", "127.0.0.1", true, true)];

        let mut public_route = sample_route(
            "rt-pub",
            "pub.cells.bitop.dev",
            "/v1",
            "alice",
            "svc-api",
            backend_addr.port(),
        );
        public_route.auth_mode = IngressAuthMode::Public;
        public_route.websocket = true;

        let mut protected_route = sample_route(
            "rt-team",
            "priv.cells.bitop.dev",
            "/",
            "alice",
            "svc-api",
            backend_addr.port(),
        );
        protected_route.auth_mode = IngressAuthMode::TeamOnly;
        protected_route.allowed_teams = vec!["platform".into()];
        protected_route.websocket = false;

        let table = Arc::new(RwLock::new(RoutingTable::compile(
            &[public_route, protected_route],
            &services,
            &peers,
            &GatewayCompileOptions::default(),
        )));

        let mut auth = GatewayAuthConfig {
            proxy_secret: Some("gw-secret".into()),
            bearer_tokens: BTreeMap::new(),
        };
        auth.bearer_tokens.insert(
            "valid-plat-token".into(),
            BearerPrincipal {
                user: "alice".into(),
                teams: BTreeSet::from(["platform".into()]),
            },
        );
        let config = Arc::new(ProxyConfig {
            auth,
            forwarded_proto: "https".into(),
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            ws_timeout: Duration::from_secs(5),
        });

        // 3. Start the live in-process reverse-proxy listener on 127.0.0.1:0.
        let proxy_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(serve_proxy_listener(proxy_listener, table, config));

        // Helper to send a raw HTTP/1.1 request and read response.
        let send_raw = |raw: String| async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            write_all_tcp(&stream, raw.as_bytes()).await.unwrap();
            let head = read_upstream_head(&stream).await.unwrap();
            read_upstream_body(&stream, &Method::POST, head)
                .await
                .unwrap()
        };

        // Test A: Public route HTTP POST forwarding, query preservation, X-Forwarded-* overwrite,
        // and hop-by-hop + secret stripping.
        let (status, headers, body) = send_raw(
            "POST /v1/echo?x=1 HTTP/1.1\r\n\
             Host: pub.cells.bitop.dev\r\n\
             Connection: keep-alive, x-custom-hop\r\n\
             Keep-Alive: timeout=99\r\n\
             X-Custom-Hop: leak\r\n\
             X-Forwarded-For: 1.2.3.4\r\n\
             X-Forwarded-Proto: http\r\n\
             X-Cells-Proxy-Secret: gw-secret\r\n\
             Content-Length: 5\r\n\r\n\
             hello"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("keep-alive")),
            "hop-by-hop keep-alive must be stripped from response"
        );
        let echoed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(echoed["path"], "/v1/echo?x=1");
        assert_eq!(echoed["proto"], "https");
        assert_eq!(echoed["fwd_host"], "pub.cells.bitop.dev");
        assert_eq!(echoed["fwd_for"], "127.0.0.1");
        assert_eq!(echoed["has_secret"], false);
        assert_eq!(echoed["has_keep_alive"], false);
        assert_eq!(echoed["has_custom_hop"], false);
        assert_eq!(echoed["body"], "hello");

        // Test B: Protected TeamOnly route rejects unauthenticated requests fail-closed (401).
        let (status, _, _) = send_raw(
            "GET /secret HTTP/1.1\r\nHost: priv.cells.bitop.dev\r\nConnection: close\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Test C: Protected TeamOnly route allows verified bearer token with matching team (200).
        let (status, _, body) = send_raw(
            "GET /secret HTTP/1.1\r\n\
             Host: priv.cells.bitop.dev\r\n\
             Authorization: Bearer valid-plat-token\r\n\
             Connection: close\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let priv_json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(priv_json["path"], "/secret");

        // Test D: WebSocket upgrade rejected (403) on route with websocket=false.
        let (status, _, _) = send_raw(
            "GET /ws HTTP/1.1\r\n\
             Host: priv.cells.bitop.dev\r\n\
             Authorization: Bearer valid-plat-token\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Test E: WebSocket upgrade succeeds (101) and relays bidirectional bytes on websocket=true route.
        let ws_stream = TcpStream::connect(proxy_addr).await.unwrap();
        let ws_req = "GET /v1/ws HTTP/1.1\r\n\
             Host: pub.cells.bitop.dev\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n";
        write_all_tcp(&ws_stream, ws_req.as_bytes()).await.unwrap();
        let ws_head = read_upstream_head(&ws_stream).await.unwrap();
        assert_eq!(ws_head.status, StatusCode::SWITCHING_PROTOCOLS);
        assert!(ws_head.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("sec-websocket-accept") && v == "ack-dGhlIHNhbXBsZSBub25jZQ=="
        }));
        write_all_tcp(&ws_stream, b"ping-ws").await.unwrap();
        let mut reply_buf = [0u8; 64];
        let n = read_tcp_chunk(&ws_stream, &mut reply_buf).await.unwrap();
        assert_eq!(&reply_buf[..n], b"echo:ping-ws");

        proxy_task.abort();
        backend_task.abort();
    }

    #[test]
    fn traefik_and_caddy_render_passthrough_and_mtls_and_reject_cross_tenant_targets() {
        let services = vec![
            sample_service("svc-alice", "alice", Some("host-a")),
            sample_service("svc-bob", "bob", Some("host-a")),
        ];
        let peers = vec![peer("host-a", "10.77.0.20", true, true)];

        // Cross-tenant targeting: alice route pointing at bob service -> rejected fail-closed.
        let cross_tenant = sample_route(
            "rt-cross",
            "evil.cells.bitop.dev",
            "/",
            "alice",
            "svc-bob",
            8080,
        );
        // Disallowed base domain -> rejected fail-closed.
        let bad_domain = sample_route(
            "rt-bad-dom",
            "app.other-domain.org",
            "/",
            "alice",
            "svc-alice",
            8080,
        );
        // Valid TLS passthrough route.
        let mut passthrough = sample_route(
            "rt-pass",
            "tcp.cells.bitop.dev",
            "/",
            "alice",
            "svc-alice",
            9443,
        );
        passthrough.tls_mode = IngressTlsMode::Passthrough;
        // Valid mTLS route.
        let mut mtls = sample_route(
            "rt-mtls",
            "mtls.cells.bitop.dev",
            "/secure",
            "alice",
            "svc-alice",
            8443,
        );
        mtls.tls_mode = IngressTlsMode::InternalCa;
        mtls.auth_mode = IngressAuthMode::Mtls;

        let opts = GatewayCompileOptions {
            allowed_base_domains: vec!["*.cells.bitop.dev".into()],
            ..Default::default()
        };
        let table = RoutingTable::compile(
            &[cross_tenant, bad_domain, passthrough, mtls],
            &services,
            &peers,
            &opts,
        );

        assert_eq!(table.routes.len(), 2);
        assert_eq!(table.rejected.len(), 2);
        assert!(
            table
                .rejected
                .iter()
                .any(|r| r.route_id == "rt-cross" && r.reason == "service_owner_mismatch")
        );
        assert!(
            table
                .rejected
                .iter()
                .any(|r| r.route_id == "rt-bad-dom" && r.reason == "disallowed_hostname")
        );

        let yaml = render_traefik_yaml(&table, &opts);
        assert!(yaml.contains("tcp:\n  routers:\n    cells-tcp-rt-pass:"));
        assert!(yaml.contains("passthrough: true"));
        assert!(yaml.contains("address: \"10.77.0.20:9443\""));
        assert!(yaml.contains("clientAuthType: \"RequireAndVerifyClientCert\""));

        let caddy = render_caddy_json(&table, &opts);
        assert_eq!(
            caddy["apps"]["http"]["servers"]["cells_ingress"]["tls_connection_policies"][0]["client_authentication"]
                ["mode"],
            "require_and_verify"
        );
    }

    #[cfg(feature = "net-plane")]
    #[test]
    fn wg_peer_conversion_maps_offline_peer_fail_closed() {
        use cells_core::net_plane::{WgPeer, WgPeerStatus};

        let online_wg = WgPeer {
            host: "host-a".into(),
            region: "us-east".into(),
            zone: "az1".into(),
            pool: "default".into(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            endpoint: Some("203.0.113.10:51820".into()),
            mesh_ip: "10.77.0.10".into(),
            allowed_ips: vec!["10.77.0.10/32".into()],
            last_handshake_at: Some(1_700_000_000),
            rtt_ms: Some(4),
            direct_routing_enabled: true,
            status: WgPeerStatus::Healthy,
            updated_at: 1_700_000_000,
        };
        let mut offline_wg = online_wg.clone();
        offline_wg.host = "host-offline".into();
        offline_wg.mesh_ip = "10.77.0.99".into();
        offline_wg.status = WgPeerStatus::Offline;

        let peers = vec![MeshPeer::from(&online_wg), MeshPeer::from(&offline_wg)];
        let services = vec![
            sample_service("svc-on", "alice", Some("host-a")),
            sample_service("svc-off", "alice", Some("host-offline")),
        ];
        let routes = vec![
            sample_route("rt-on", "on.cells.bitop.dev", "/", "alice", "svc-on", 8080),
            sample_route(
                "rt-off",
                "off.cells.bitop.dev",
                "/",
                "alice",
                "svc-off",
                8080,
            ),
        ];

        let table = RoutingTable::compile(
            &routes,
            &services,
            &peers,
            &GatewayCompileOptions::default(),
        );
        assert_eq!(table.routes.len(), 1);
        assert_eq!(table.routes[0].route_id, "rt-on");
        assert_eq!(table.routes[0].backend_url, "http://10.77.0.10:8080");
        assert_eq!(table.rejected.len(), 1);
        assert_eq!(table.rejected[0].route_id, "rt-off");
        assert_eq!(table.rejected[0].reason, "no_mesh_or_relay_endpoint");
    }

    #[tokio::test]
    async fn live_proxy_handles_chunked_responses_unknown_routes_and_wrong_team_forbidden() {
        // Backend returning a Transfer-Encoding: chunked HTTP/1.1 response.
        let backend_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (stream, _) = backend_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = read_tcp_chunk(&stream, &mut buf).await;
            let raw_resp = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/plain\r\n\
                Transfer-Encoding: chunked\r\n\
                Connection: close\r\n\r\n\
                5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
            write_all_tcp(&stream, raw_resp.as_bytes()).await.unwrap();
        });

        let services = vec![sample_service("svc-c", "alice", Some("host-c"))];
        let peers = vec![peer("host-c", "127.0.0.1", true, true)];
        let mut route = sample_route(
            "rt-chunk",
            "chunk.cells.bitop.dev",
            "/data",
            "alice",
            "svc-c",
            backend_addr.port(),
        );
        route.auth_mode = IngressAuthMode::TeamOnly;
        route.allowed_teams = vec!["platform".into()];

        let table = Arc::new(RwLock::new(RoutingTable::compile(
            &[route],
            &services,
            &peers,
            &GatewayCompileOptions::default(),
        )));

        let mut auth = GatewayAuthConfig::default();
        auth.bearer_tokens.insert(
            "tok-good".into(),
            BearerPrincipal {
                user: "alice".into(),
                teams: BTreeSet::from(["platform".into()]),
            },
        );
        auth.bearer_tokens.insert(
            "tok-wrong-team".into(),
            BearerPrincipal {
                user: "bob".into(),
                teams: BTreeSet::from(["billing".into()]),
            },
        );
        let config = Arc::new(ProxyConfig {
            auth,
            ..Default::default()
        });

        let proxy_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(serve_proxy_listener(proxy_listener, table, config));

        let send_raw = |raw: String| async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            write_all_tcp(&stream, raw.as_bytes()).await.unwrap();
            let head = read_upstream_head(&stream).await.unwrap();
            read_upstream_body(&stream, &Method::GET, head)
                .await
                .unwrap()
        };

        // 1. Unknown host -> 404.
        let (status, _, _) = send_raw(
            "GET /data HTTP/1.1\r\nHost: unknown.cells.bitop.dev\r\nConnection: close\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 2. Authenticated token with wrong team -> 403 Forbidden.
        let (status, _, _) = send_raw(
            "GET /data HTTP/1.1\r\n\
             Host: chunk.cells.bitop.dev\r\n\
             Authorization: Bearer tok-wrong-team\r\n\
             Connection: close\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 3. Valid token -> chunked response decoded and forwarded cleanly as 200.
        let (status, _, body) = send_raw(
            "GET /data/item HTTP/1.1\r\n\
             Host: chunk.cells.bitop.dev\r\n\
             Authorization: Bearer tok-good\r\n\
             Connection: close\r\n\r\n"
                .into(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"hello world");

        proxy_task.abort();
        backend_task.abort();
    }
}
