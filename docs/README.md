# expose - Documentation

Focused guides covering one topic each. Start with [Quick Start](quick-start.md) to get running in 5 minutes.

## Getting Started

- [Quick Start](quick-start.md) - Up and running in 5 minutes
- [Architecture Overview](architecture-overview.md) - How expose works under the hood

## Configuration

- [Server Configuration](server-configuration.md) - All server flags, env vars, and defaults
- [Client Configuration](client-configuration.md) - All client flags, credentials, and tunnel types
- [expose up](expose-up.md) - Multi-route project config (`expose.yml`)
- [TLS Modes](tls-modes.md) - Auto vs dynamic vs wildcard TLS
- [Wildcard certificates with GoDaddy](wildcard-godaddy.md) - Automated DNS-01 issuance, renewal, and service configuration
- [API Keys](api-keys.md) - Create, list, revoke keys and pepper management

## Features

- [TURN relay](turn-relay.md) - Public WebRTC relay with UDP, TCP/TLS and temporary credentials
- [Static Sites](static-sites.md) - Expose folders, SPAs, and Markdown docs
- [Static site publishing](publishing.md) - Upload sites for persistent server-side hosting with optional TTLs
- [Client Dashboard](client-dashboard.md) - Real-time terminal UI, metrics, and keyboard shortcuts
- [Web Application Firewall](waf.md) - Built-in WAF rules, configuration, and dashboard
- [Security Model](security.md) - Authentication, encryption, and attack mitigation
- [Auto-Update](auto-update.md) - Automatic and manual binary updates
- [Upgrading](upgrading.md) - Breaking changes and what to set before an update

## DNS Setup

- [Cloudflare](dns-cloudflare.md) - A and wildcard records on Cloudflare (proxy disabled)
- [GoDaddy](dns-godaddy.md) - A and wildcard records on GoDaddy
- [Namecheap](dns-namecheap.md) - A and wildcard records on Namecheap

## Deployment

- [VPS Deployment](vps-deployment.md) - Deploy on DigitalOcean, Hetzner, AWS Lightsail, etc.
- [Port Forwarding](port-forwarding.md) - Router / NAT port forwarding for home servers
- [UDP Deployment Topologies](udp-deployment-topologies.md) - HTTP/3 QUIC routing through NAT, firewalls, and load balancers

## Scenarios

- [Local Testing](local-testing.md) - Single-machine E2E using `127.0.0.1.sslip.io`
- [Performance Testing](performance-testing.md) - Focused benchmarks for server, client, store, and protocol hot paths
- [Benchmark Report](benchmark.md) - Generated transport benchmark results

## Reference

- [Temporary Host Allocation](temporary-host-allocation.md) - How temporary subdomain slugs are generated

## Help

- [Troubleshooting](troubleshooting.md) - Common issues and fixes
